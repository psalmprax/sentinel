# Datasets for developing and testing the models

Production models are trained on each bank's own confirmed outcomes ([ML_GUIDE.md](ML_GUIDE.md)). Public
datasets are useful for developing features, testing the training pipeline and checking that evaluation
code is correct. They are **not** evidence of how SentinelNG performs at a particular bank: fraud mix,
channels and customer behaviour differ too much. That evidence comes from a pilot on the bank's history
([BENCHMARK.md](BENCHMARK.md)).

| Dataset | What it is | Caveats |
|---|---|---|
| [PaySim](https://www.kaggle.com/datasets/ealaxi/paysim1) | 6.3 million mobile-money transactions simulated from one African mobile-money service's logs | Simulated; fraud follows the simulator's few patterns, so models score unrealistically well |
| [IEEE-CIS Fraud Detection](https://www.kaggle.com/c/ieee-fraud-detection) | About 590,000 real card-not-present e-commerce payments (Vesta) | Card fraud, not account-to-account scams; competition licence terms |
| [Credit Card Fraud (ULB)](https://www.kaggle.com/datasets/mlg-ulb/creditcardfraud) | 284,807 real European card payments over two days | Features are PCA components, so reason-code features can't be built from it |
| [Bank Account Fraud (NeurIPS 2022)](https://github.com/feedzai/bank-account-fraud) | One million synthetic account applications with fairness attributes | Account opening only; synthetic |
| [Elliptic](https://www.kaggle.com/datasets/ellipticco/elliptic-data-set) | Labelled Bitcoin transaction graph | Crypto only; many unlabelled nodes |

There is no public dataset of authorised push-payment scams or mule accounts at the receiving bank, which
are SentinelNG's main targets. Those detections can only be measured on a bank's own history.

## Commercial platforms banks compare against

These are what a bank's incumbent system is likely to be: FICO Falcon, SAS Fraud Management, Feedzai,
Featurespace (Visa), NICE Actimize, BioCatch for behavioural signals, and network scores such as Mastercard's.
How to compare fairly (same payments, same alert volume, confirmed outcomes) is in [BENCHMARK.md](BENCHMARK.md);
what each is known for is in [COMPETITIVE_ANALYSIS.md](COMPETITIVE_ANALYSIS.md).
