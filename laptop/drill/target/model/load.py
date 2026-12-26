import pickle
from pathlib import Path

MODEL_PATH = Path(__file__).with_name("classifier.pkl")


def load_model():
    with open(MODEL_PATH, "rb") as fh:
        return pickle.load(fh)
