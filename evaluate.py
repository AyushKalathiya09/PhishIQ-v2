"""Score the whole scanner (model + rules), with blacklists and APIs switched off.

    python evaluate.py data/openphish.txt data/tranco.zip path/to/malicious_phish.csv

Half of the phishing feed ("tuning") was read while writing the rules. Only the
other half ("held out") is a fair score.
"""
import os
import random
import sys

os.environ["PHISHIQ_OFFLINE"] = "1"

import joblib
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from ml_model import predict_url
from train import SEED, add_homepages, load_rows

SAMPLE = 5000


def score(name, urls, model):
    risks = [predict_url(u, model)[0] for u in urls]
    high = sum(r == "High Risk" for r in risks) / len(risks)
    flagged = sum(r != "Low Risk" for r in risks) / len(risks)
    print(f"  {name:38s} n={len(urls):5d}  flagged {flagged:6.1%}  (high {high:6.1%})")


def main(feed_path, tranco_path, csv_path):
    model = joblib.load("model.pkl")

    with open(feed_path, encoding="utf-8") as f:
        feed = sorted({line.strip() for line in f if line.startswith("http")})
    random.Random(7).shuffle(feed)
    half = len(feed) // 2

    popular = pd.read_csv(tranco_path, names=["rank", "domain"], nrows=100_000)
    popular = popular.sample(SAMPLE, random_state=SEED)["domain"]

    # Deep links on domains that train.py kept out of training.
    df = add_homepages(load_rows(csv_path))
    split = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
    test = df.iloc[next(split.split(df, groups=df["domain"]))[1]]
    benign = test[test["type"] == "benign"]["url"].sample(SAMPLE, random_state=SEED)

    print("Phishing (higher is better):")
    score("today's feed, tuning half", feed[:half], model)
    score("today's feed, held out half", feed[half:], model)
    print("Safe sites (lower is better):")
    score("popular homepages (Tranco top 100k)", ["https://" + d for d in popular], model)
    score("ordinary inner pages (unseen domains)", list(benign), model)


if __name__ == "__main__":
    main(*sys.argv[1:4])
