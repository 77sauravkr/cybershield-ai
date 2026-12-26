# Machine learning models

Two models ship in `backend/app/ml/artifacts`. Both only add to clear rules, and both explain each score with its five strongest reasons. If a model file is missing, late or broken, scoring goes on with rules alone and says so.

| | BankShield | FraudSense AI |
|---|---|---|
| Method | Isolation Forest | Isolation Forest and gradient-boosted trees |
| PR-AUC on held-out data (needs 0.72) | 0.998 | 0.993 |
| Recall at 2% false alarms (needs 0.78) | 1.00 | 0.99 |
| Slowest 5% of scores (limit 25 ms) | under 1 ms | under 25 ms |

**These numbers come from synthetic data.** They prove that the pipeline works. They do not predict accuracy at a real bank, which will be lower. Before relying on the models with a customer:

1. Run in shadow mode on the customer's own events for at least four weeks. Shadow scores are stored but raise no alerts.
2. Have analysts mark results as fraud or false alarm in FraudSense AI.
3. Retrain on that data, compare, and promote under Platform Admin, Models. Only a model that passes the gates can be promoted.

## Retrain

```bash
cd backend
uv run python ../ml_training/pipelines/train_bankshield.py
uv run python ../ml_training/pipelines/train_fraudsense.py
uv run pytest tests/test_models.py    # accuracy and speed gates, also in CI
```

Training writes the model, its checksums and an evaluation report. Models are plain number files, never pickles, so loading one cannot run code.

## Watch it

A daily job compares live inputs with the training data (PSI and Kolmogorov-Smirnov). A PSI of 0.25 or more shows as drift under Platform Admin and means: check for a real change in behaviour first, then retrain.
