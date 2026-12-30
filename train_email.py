"""Train email_model.pkl, which scores the wording of a message.

    python train_email.py data

Data: "Phishing Email Curated Datasets" (Champa et al., zenodo.org/records/8339691,
CC BY 4.0). Label 1 means phishing or spam. SpamAssasin is never trained on; it
shows how the model does on mail from a source it has not seen.
"""
import csv
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

TRAIN = ['CEAS_08.csv', 'Nazario_5.csv', 'Nigerian_5.csv', 'Enron.csv', 'Ling.csv',
         'TREC_06.csv', 'TREC_07.csv']
UNSEEN = 'SpamAssasin.csv'
SEED = 42


def load(path):
    csv.field_size_limit(10_000_000)
    df = pd.read_csv(path, usecols=['subject', 'body', 'label'], engine='python',
                     on_bad_lines='skip')
    df['text'] = (df['subject'].fillna('') + '\n' + df['body'].fillna('')).str[:20_000]
    df = df.assign(label=pd.to_numeric(df['label'], errors='coerce'))  # some files store 1.0
    df = df[df['label'].isin([0, 1])]
    return df.assign(label=df['label'].astype(int))[['text', 'label']]


def report(name, model, texts, labels, threshold):
    prob = model.predict_proba(texts)[:, 1]
    labels = np.asarray(labels)
    flagged = prob >= threshold
    print(f"{name}: n={len(labels):,}  roc_auc={roc_auc_score(labels, prob):.3f}  "
          f"caught={flagged[labels == 1].mean():.1%}  false_alarms={flagged[labels == 0].mean():.1%}")


def main(folder='data'):
    folder = Path(folder)
    df = pd.concat([load(folder / name) for name in TRAIN]).drop_duplicates('text')
    unseen = load(folder / UNSEEN)
    unseen = unseen[~unseen['text'].isin(set(df['text']))]

    x_train, x_test, y_train, y_test = train_test_split(
        df['text'], df['label'], test_size=0.2, random_state=SEED, stratify=df['label'])
    model = make_pipeline(
        # Letters only: dates, addresses and list names would identify the dataset.
        TfidfVectorizer(token_pattern=r'(?u)\b[a-zA-Z]{2,20}\b', ngram_range=(1, 2),
                        min_df=5, max_features=60_000, sublinear_tf=True,
                        dtype=np.float32),
        LogisticRegression(C=4, max_iter=1000, class_weight='balanced'))
    model.fit(x_train, y_train)

    for threshold in (0.7, 0.9):
        print(f"-- threshold {threshold}")
        report('same sources, held out', model, x_test, y_test, threshold)
        report('unseen source         ', model, unseen['text'], unseen['label'], threshold)

    joblib.dump(model, 'email_model.pkl', compress=3)
    print("Saved email_model.pkl")


if __name__ == '__main__':
    main(*sys.argv[1:2])
