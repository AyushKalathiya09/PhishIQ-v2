"""Train model.pkl from raw labelled URLs.

    python train.py path/to/malicious_phish.csv

The CSV needs the columns "url" and "type". "phishing" and "malware" rows are
treated as bad, "benign" rows as safe, anything else is ignored.
"""
import sys

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit

from features import FEATURE_NAMES, extract_features, parse_url

SEED = 42


def load_rows(csv_path):
    df = pd.read_csv(csv_path, usecols=['url', 'type']).dropna().drop_duplicates('url')
    df = df[df['type'].isin(['phishing', 'malware', 'benign'])].copy()
    df['label'] = (df['type'] != 'benign').astype(int)

    hosts, domains, keep = [], [], []
    for url in df['url']:
        try:
            _, host, _, registered = parse_url(url)
        except ValueError:          # a few rows are not parseable URLs
            host, registered = '', ''
        hosts.append(host)
        domains.append(registered)
        keep.append(bool(host))
    df['host'], df['domain'] = hosts, domains
    return df[keep]


def add_homepages(df):
    """Most benign rows are deep links, so also show the model bare homepages.
    Without this it learns that "no path" means phishing."""
    hosts = df.loc[df['label'] == 0, ['host', 'domain']].drop_duplicates('host')
    hosts = hosts.sample(min(len(hosts), 40_000), random_state=SEED)
    return pd.concat([df, hosts.assign(url=hosts['host'], label=0)], ignore_index=True)


def train_model(save_path='model.pkl', csv_path='malicious_phish.csv'):
    try:
        df = load_rows(csv_path)
    except FileNotFoundError:
        raise FileNotFoundError(
            f"{csv_path} not found. Download the 'Malicious URLs dataset' from Kaggle, "
            "then run: python train.py path/to/malicious_phish.csv")
    df = add_homepages(df)
    X = np.array([list(extract_features(u).values()) for u in df['url']])
    y = df['label'].to_numpy()

    # Whole domains go to either train or test, so the score reflects how the
    # model handles sites it has never seen.
    split = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
    train_idx, test_idx = next(split.split(X, y, groups=df['domain']))

    model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1,
                                           random_state=SEED)
    model.fit(X[train_idx], y[train_idx])

    prob = model.predict_proba(X[test_idx])[:, 1]
    pred, truth = prob >= 0.5, y[test_idx]
    tn, fp, fn, tp = confusion_matrix(truth, pred).ravel()
    print(f"Rows: {len(y):,}  features: {len(FEATURE_NAMES)}")
    print("Test on unseen domains:")
    for name, value in [('accuracy', accuracy_score(truth, pred)),
                        ('precision', precision_score(truth, pred)),
                        ('recall', recall_score(truth, pred)),
                        ('f1', f1_score(truth, pred)),
                        ('roc_auc', roc_auc_score(truth, prob)),
                        ('false_positive_rate', fp / (fp + tn))]:
        print(f"  {name:20s} {value:.4f}")

    joblib.dump(model, save_path)
    print(f"Model saved to {save_path}")
    return model


if __name__ == '__main__':
    train_model(csv_path=sys.argv[1] if len(sys.argv) > 1 else 'malicious_phish.csv')
