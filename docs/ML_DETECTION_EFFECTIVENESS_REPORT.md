# Controlled ML detection effectiveness

Model A was selected on validation and generalized at the frozen security operating point. On 714 test targets it detected 53 of 65 known security rows and flagged 22 of 554 known legitimate rows. The existing any-rule baseline detected 11 and flagged 29, respectively. Their union would cover 42 additional security-labelled events and add 15 legitimate flags relative to rules alone. All 11 independently grouped security episodes were already detected by the existing rules. The experiment supports shadow-only evaluation in Task 012. [Evaluation schema](ML_EVALUATION_SCHEMA.md) · [Integration recommendation](HYBRID_DETECTION_READINESS.md)

## Validation operating points

| Objective | Rows | Positive | Negative | Unknown | Prevalence |
| --- | --- | --- | --- | --- | --- |
| behaviour | 711 | 147 | 370 | 194 | 28.43% |
| security | 711 | 53 | 548 | 110 | 8.82% |

Threshold metrics are conditional on evidence. The JSON reports also include operational recall and FPR over all labelled rows, all abstentions, specificity, FNR, balanced accuracy and uncertainty.

| Detector | Objective | Threshold | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | behaviour | fpr_01 / 0.604815867385292 | 84 | 3 | 367 | 63 | 96.55% | 57.14% | 71.79% | 0.81% | 100.00% |
| A | behaviour | fpr_05 / 0.5745255778595906 | 103 | 15 | 355 | 44 | 87.29% | 70.07% | 77.74% | 4.05% | 100.00% |
| A | behaviour | fpr_10 / 0.5366126409475929 | 116 | 37 | 333 | 31 | 75.82% | 78.91% | 77.33% | 10.00% | 100.00% |
| A | behaviour | max_f1 / 0.5648921382404625 | 107 | 20 | 350 | 40 | 84.25% | 72.79% | 78.10% | 5.41% | 100.00% |
| B | behaviour | fpr_01 / 0.603112897869398 | 82 | 3 | 367 | 65 | 96.47% | 55.78% | 70.69% | 0.81% | 100.00% |
| B | behaviour | fpr_05 / 0.5620749739703904 | 96 | 16 | 354 | 51 | 85.71% | 65.31% | 74.13% | 4.32% | 100.00% |
| B | behaviour | fpr_10 / 0.537383700265692 | 114 | 34 | 336 | 33 | 77.03% | 77.55% | 77.29% | 9.19% | 100.00% |
| B | behaviour | max_f1 / 0.5496724886398714 | 109 | 22 | 348 | 38 | 83.21% | 74.15% | 78.42% | 5.95% | 100.00% |
| C | behaviour | fpr_01 / 0.5795498351069103 | 61 | 3 | 367 | 86 | 95.31% | 41.50% | 57.82% | 0.81% | 100.00% |
| C | behaviour | fpr_05 / 0.5439953952116757 | 94 | 18 | 352 | 53 | 83.93% | 63.95% | 72.59% | 4.86% | 100.00% |
| C | behaviour | fpr_10 / 0.5198747866937279 | 108 | 34 | 336 | 39 | 76.06% | 73.47% | 74.74% | 9.19% | 100.00% |
| C | behaviour | max_f1 / 0.529543637864069 | 104 | 26 | 344 | 43 | 80.00% | 70.75% | 75.09% | 7.03% | 100.00% |
| any_rule | behaviour | default | 23 | 1 | 369 | 124 | 95.83% | 15.65% | 26.90% | 0.27% | 100.00% |
| any_stat | behaviour | default | 55 | 5 | 351 | 91 | 91.67% | 37.67% | 53.40% | 1.40% | 96.77% |
| failed_login_burst | behaviour | default | 8 | 0 | 370 | 139 | 100.00% | 5.44% | 10.32% | 0.00% | 100.00% |
| risk_critical | behaviour | 75 | 0 | 0 | 370 | 147 | — | 0.00% | 0.00% | 0.00% | 100.00% |
| risk_high | behaviour | 50 | 0 | 0 | 370 | 147 | — | 0.00% | 0.00% | 0.00% | 100.00% |
| risk_medium | behaviour | 25 | 8 | 0 | 370 | 139 | 100.00% | 5.44% | 10.32% | 0.00% | 100.00% |
| stat_frequency | behaviour | default | 52 | 4 | 336 | 84 | 92.86% | 38.24% | 54.17% | 1.18% | 91.56% |
| stat_hour | behaviour | default | 6 | 1 | 336 | 61 | 85.71% | 8.96% | 16.22% | 0.30% | 80.45% |
| unfamiliar_device | behaviour | default | 14 | 0 | 370 | 133 | 100.00% | 9.52% | 17.39% | 0.00% | 100.00% |
| unfamiliar_ip | behaviour | default | 1 | 1 | 369 | 146 | 50.00% | 0.68% | 1.34% | 0.27% | 100.00% |
| A | security | fpr_01 / 0.615637093199213 | 37 | 4 | 544 | 16 | 90.24% | 69.81% | 78.72% | 0.73% | 100.00% |
| A | security | fpr_05 / 0.5792263264688742 | 38 | 21 | 527 | 15 | 64.41% | 71.70% | 67.86% | 3.83% | 100.00% |
| A | security | fpr_10 / 0.5687836676365571 | 39 | 33 | 515 | 14 | 54.17% | 73.58% | 62.40% | 6.02% | 100.00% |
| A | security | max_f1 / 0.615637093199213 | 37 | 4 | 544 | 16 | 90.24% | 69.81% | 78.72% | 0.73% | 100.00% |
| B | security | fpr_01 / 0.6191666613259141 | 37 | 1 | 547 | 16 | 97.37% | 69.81% | 81.32% | 0.18% | 100.00% |
| B | security | fpr_05 / 0.6191666613259141 | 37 | 1 | 547 | 16 | 97.37% | 69.81% | 81.32% | 0.18% | 100.00% |
| B | security | fpr_10 / 0.5486979750564641 | 38 | 51 | 497 | 15 | 42.70% | 71.70% | 53.52% | 9.31% | 100.00% |
| B | security | max_f1 / 0.6191666613259141 | 37 | 1 | 547 | 16 | 97.37% | 69.81% | 81.32% | 0.18% | 100.00% |
| C | security | fpr_01 / 0.5922362857882425 | 24 | 5 | 543 | 29 | 82.76% | 45.28% | 58.54% | 0.91% | 100.00% |
| C | security | fpr_05 / 0.5629329546743091 | 37 | 17 | 531 | 16 | 68.52% | 69.81% | 69.16% | 3.10% | 100.00% |
| C | security | fpr_10 / 0.5323051796613653 | 38 | 44 | 504 | 15 | 46.34% | 71.70% | 56.30% | 8.03% | 100.00% |
| C | security | max_f1 / 0.5629329546743091 | 37 | 17 | 531 | 16 | 68.52% | 69.81% | 69.16% | 3.10% | 100.00% |
| any_rule | security | default | 9 | 26 | 522 | 44 | 25.71% | 16.98% | 20.45% | 4.74% | 100.00% |
| any_stat | security | default | 19 | 5 | 521 | 34 | 79.17% | 35.85% | 49.35% | 0.95% | 96.77% |
| failed_login_burst | security | default | 0 | 0 | 548 | 53 | — | 0.00% | 0.00% | 0.00% | 100.00% |
| risk_critical | security | 75 | 0 | 0 | 548 | 53 | — | 0.00% | 0.00% | 0.00% | 100.00% |
| risk_high | security | 50 | 0 | 0 | 548 | 53 | — | 0.00% | 0.00% | 0.00% | 100.00% |
| risk_medium | security | 25 | 0 | 0 | 548 | 53 | — | 0.00% | 0.00% | 0.00% | 100.00% |
| stat_frequency | security | default | 16 | 4 | 497 | 37 | 80.00% | 30.19% | 43.84% | 0.80% | 91.56% |
| stat_hour | security | default | 6 | 1 | 489 | 14 | 85.71% | 30.00% | 44.44% | 0.20% | 80.45% |
| unfamiliar_device | security | default | 9 | 20 | 528 | 44 | 31.03% | 16.98% | 21.95% | 3.65% | 100.00% |
| unfamiliar_ip | security | default | 0 | 6 | 542 | 53 | 0.00% | 0.00% | 0.00% | 1.09% | 100.00% |

### Validation continuous ranking

| Detector | Objective | Population | Evaluated | Positive prevalence | ROC-AUC | Average precision |
| --- | --- | --- | --- | --- | --- | --- |
| A | behaviour | native | 517 | 28.43% | 0.9136 | 0.8735 |
| B | behaviour | native | 517 | 28.43% | 0.9132 | 0.8664 |
| C | behaviour | native | 517 | 28.43% | 0.8998 | 0.8286 |
| risk_score | behaviour | native | 517 | 28.43% | 0.5770 | 0.3921 |
| stat_frequency | behaviour | native | 476 | 28.57% | 0.8065 | 0.7210 |
| stat_hour | behaviour | native | 404 | 16.58% | 0.5758 | 0.3037 |
| A | behaviour | common | 378 | 15.08% | 0.8647 | 0.6507 |
| B | behaviour | common | 378 | 15.08% | 0.8772 | 0.6793 |
| C | behaviour | common | 378 | 15.08% | 0.8639 | 0.6170 |
| risk_score | behaviour | common | 378 | 15.08% | 0.6228 | 0.3594 |
| stat_frequency | behaviour | common | 378 | 15.08% | 0.7759 | 0.5839 |
| stat_hour | behaviour | common | 378 | 15.08% | 0.5961 | 0.3181 |
| A | security | native | 601 | 8.82% | 0.8880 | 0.7689 |
| B | security | native | 601 | 8.82% | 0.8830 | 0.7625 |
| C | security | native | 601 | 8.82% | 0.8747 | 0.6845 |
| risk_score | security | native | 601 | 8.82% | 0.5612 | 0.1169 |
| stat_frequency | security | native | 554 | 9.57% | 0.7692 | 0.4889 |
| stat_hour | security | native | 510 | 3.92% | 0.7097 | 0.4986 |
| A | security | common | 485 | 4.12% | 0.7515 | 0.4292 |
| B | security | common | 485 | 4.12% | 0.7648 | 0.4265 |
| C | security | common | 485 | 4.12% | 0.7624 | 0.4253 |
| risk_score | security | common | 485 | 4.12% | 0.6806 | 0.1478 |
| stat_frequency | security | common | 485 | 4.12% | 0.7178 | 0.3279 |
| stat_hour | security | common | 485 | 4.12% | 0.7093 | 0.4996 |

## Test operating points

| Objective | Rows | Positive | Negative | Unknown | Prevalence |
| --- | --- | --- | --- | --- | --- |
| behaviour | 714 | 144 | 357 | 213 | 28.74% |
| security | 714 | 65 | 554 | 95 | 10.50% |

Threshold metrics are conditional on evidence. The JSON reports also include operational recall and FPR over all labelled rows, all abstentions, specificity, FNR, balanced accuracy and uncertainty.

| Detector | Objective | Threshold | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | behaviour | fpr_01 / 0.604815867385292 | 98 | 3 | 354 | 46 | 97.03% | 68.06% | 80.00% | 0.84% | 100.00% |
| A | behaviour | fpr_05 / 0.5745255778595906 | 111 | 15 | 342 | 33 | 88.10% | 77.08% | 82.22% | 4.20% | 100.00% |
| A | behaviour | fpr_10 / 0.5366126409475929 | 122 | 39 | 318 | 22 | 75.78% | 84.72% | 80.00% | 10.92% | 100.00% |
| A | behaviour | max_f1 / 0.5648921382404625 | 115 | 20 | 337 | 29 | 85.19% | 79.86% | 82.44% | 5.60% | 100.00% |
| B | behaviour | fpr_01 / 0.603112897869398 | 102 | 4 | 353 | 42 | 96.23% | 70.83% | 81.60% | 1.12% | 100.00% |
| B | behaviour | fpr_05 / 0.5620749739703904 | 117 | 22 | 335 | 27 | 84.17% | 81.25% | 82.69% | 6.16% | 100.00% |
| B | behaviour | fpr_10 / 0.537383700265692 | 124 | 35 | 322 | 20 | 77.99% | 86.11% | 81.85% | 9.80% | 100.00% |
| B | behaviour | max_f1 / 0.5496724886398714 | 120 | 29 | 328 | 24 | 80.54% | 83.33% | 81.91% | 8.12% | 100.00% |
| C | behaviour | fpr_01 / 0.5795498351069103 | 85 | 4 | 353 | 59 | 95.51% | 59.03% | 72.96% | 1.12% | 100.00% |
| C | behaviour | fpr_05 / 0.5439953952116757 | 113 | 21 | 336 | 31 | 84.33% | 78.47% | 81.29% | 5.88% | 100.00% |
| C | behaviour | fpr_10 / 0.5198747866937279 | 120 | 36 | 321 | 24 | 76.92% | 83.33% | 80.00% | 10.08% | 100.00% |
| C | behaviour | max_f1 / 0.529543637864069 | 117 | 27 | 330 | 27 | 81.25% | 81.25% | 81.25% | 7.56% | 100.00% |
| any_rule | behaviour | default | 34 | 1 | 356 | 110 | 97.14% | 23.61% | 37.99% | 0.28% | 100.00% |
| any_stat | behaviour | default | 43 | 3 | 343 | 82 | 93.48% | 34.40% | 50.29% | 0.87% | 95.52% |
| failed_login_burst | behaviour | default | 11 | 1 | 356 | 133 | 91.67% | 7.64% | 14.10% | 0.28% | 100.00% |
| risk_critical | behaviour | 75 | 0 | 0 | 357 | 144 | — | 0.00% | 0.00% | 0.00% | 100.00% |
| risk_high | behaviour | 50 | 0 | 0 | 357 | 144 | — | 0.00% | 0.00% | 0.00% | 100.00% |
| risk_medium | behaviour | 25 | 13 | 1 | 356 | 131 | 92.86% | 9.03% | 16.46% | 0.28% | 100.00% |
| stat_frequency | behaviour | default | 40 | 2 | 310 | 73 | 95.24% | 35.40% | 51.61% | 0.64% | 87.68% |
| stat_hour | behaviour | default | 10 | 1 | 321 | 34 | 90.91% | 22.73% | 36.36% | 0.31% | 80.11% |
| unfamiliar_device | behaviour | default | 20 | 0 | 357 | 124 | 100.00% | 13.89% | 24.39% | 0.00% | 100.00% |
| unfamiliar_ip | behaviour | default | 5 | 0 | 357 | 139 | 100.00% | 3.47% | 6.71% | 0.00% | 100.00% |
| A | security | fpr_01 / 0.615637093199213 | 47 | 5 | 549 | 18 | 90.38% | 72.31% | 80.34% | 0.90% | 100.00% |
| A | security | fpr_05 / 0.5792263264688742 | 53 | 22 | 532 | 12 | 70.67% | 81.54% | 75.71% | 3.97% | 100.00% |
| A | security | fpr_10 / 0.5687836676365571 | 53 | 34 | 520 | 12 | 60.92% | 81.54% | 69.74% | 6.14% | 100.00% |
| A | security | max_f1 / 0.615637093199213 | 47 | 5 | 549 | 18 | 90.38% | 72.31% | 80.34% | 0.90% | 100.00% |
| B | security | fpr_01 / 0.6191666613259141 | 48 | 5 | 549 | 17 | 90.57% | 73.85% | 81.36% | 0.90% | 100.00% |
| B | security | fpr_05 / 0.6191666613259141 | 48 | 5 | 549 | 17 | 90.57% | 73.85% | 81.36% | 0.90% | 100.00% |
| B | security | fpr_10 / 0.5486979750564641 | 53 | 46 | 508 | 12 | 53.54% | 81.54% | 64.63% | 8.30% | 100.00% |
| B | security | max_f1 / 0.6191666613259141 | 48 | 5 | 549 | 17 | 90.57% | 73.85% | 81.36% | 0.90% | 100.00% |
| C | security | fpr_01 / 0.5922362857882425 | 39 | 2 | 552 | 26 | 95.12% | 60.00% | 73.58% | 0.36% | 100.00% |
| C | security | fpr_05 / 0.5629329546743091 | 49 | 12 | 542 | 16 | 80.33% | 75.38% | 77.78% | 2.17% | 100.00% |
| C | security | fpr_10 / 0.5323051796613653 | 53 | 34 | 520 | 12 | 60.92% | 81.54% | 69.74% | 6.14% | 100.00% |
| C | security | max_f1 / 0.5629329546743091 | 49 | 12 | 542 | 16 | 80.33% | 75.38% | 77.78% | 2.17% | 100.00% |
| any_rule | security | default | 11 | 29 | 525 | 54 | 27.50% | 16.92% | 20.95% | 5.23% | 100.00% |
| any_stat | security | default | 22 | 3 | 538 | 39 | 88.00% | 36.07% | 51.16% | 0.55% | 95.52% |
| failed_login_burst | security | default | 0 | 1 | 553 | 65 | 0.00% | 0.00% | 0.00% | 0.18% | 100.00% |
| risk_critical | security | 75 | 0 | 0 | 554 | 65 | — | 0.00% | 0.00% | 0.00% | 100.00% |
| risk_high | security | 50 | 0 | 0 | 554 | 65 | — | 0.00% | 0.00% | 0.00% | 100.00% |
| risk_medium | security | 25 | 2 | 1 | 553 | 63 | 66.67% | 3.08% | 5.88% | 0.18% | 100.00% |
| stat_frequency | security | default | 19 | 2 | 497 | 38 | 90.48% | 33.33% | 48.72% | 0.40% | 87.68% |
| stat_hour | security | default | 10 | 1 | 511 | 12 | 90.91% | 45.45% | 60.61% | 0.20% | 80.11% |
| unfamiliar_device | security | default | 11 | 26 | 528 | 54 | 29.73% | 16.92% | 21.57% | 4.69% | 100.00% |
| unfamiliar_ip | security | default | 2 | 2 | 552 | 63 | 50.00% | 3.08% | 5.80% | 0.36% | 100.00% |

### Test continuous ranking

| Detector | Objective | Population | Evaluated | Positive prevalence | ROC-AUC | Average precision |
| --- | --- | --- | --- | --- | --- | --- |
| A | behaviour | native | 501 | 28.74% | 0.9313 | 0.9059 |
| B | behaviour | native | 501 | 28.74% | 0.9444 | 0.9173 |
| C | behaviour | native | 501 | 28.74% | 0.9343 | 0.8996 |
| risk_score | behaviour | native | 501 | 28.74% | 0.6165 | 0.4460 |
| stat_frequency | behaviour | native | 425 | 26.59% | 0.7896 | 0.7011 |
| stat_hour | behaviour | native | 366 | 12.02% | 0.7501 | 0.4662 |
| A | behaviour | common | 320 | 10.00% | 0.8851 | 0.7232 |
| B | behaviour | common | 320 | 10.00% | 0.9043 | 0.7389 |
| C | behaviour | common | 320 | 10.00% | 0.8873 | 0.6977 |
| risk_score | behaviour | common | 320 | 10.00% | 0.7500 | 0.5500 |
| stat_frequency | behaviour | common | 320 | 10.00% | 0.7223 | 0.4756 |
| stat_hour | behaviour | common | 320 | 10.00% | 0.8069 | 0.4882 |
| A | security | native | 619 | 10.50% | 0.9245 | 0.8489 |
| B | security | native | 619 | 10.50% | 0.9360 | 0.8510 |
| C | security | native | 619 | 10.50% | 0.9339 | 0.8303 |
| risk_score | security | native | 619 | 10.50% | 0.5591 | 0.1561 |
| stat_frequency | security | native | 556 | 10.25% | 0.7762 | 0.5354 |
| stat_hour | security | native | 534 | 4.12% | 0.8143 | 0.6839 |
| A | security | common | 488 | 3.69% | 0.8435 | 0.6437 |
| B | security | common | 488 | 3.69% | 0.8572 | 0.6239 |
| C | security | common | 488 | 3.69% | 0.8616 | 0.6461 |
| risk_score | security | common | 488 | 3.69% | 0.7537 | 0.2190 |
| stat_frequency | security | common | 488 | 3.69% | 0.7304 | 0.4484 |
| stat_hour | security | common | 488 | 3.69% | 0.8082 | 0.6670 |

## Generalization and evidence coverage

Model A at the frozen security 5% point. Slices overlap and retain unknown rows in coverage. The full reports include every detector and scenario slice.

| Slice | Rows | Positive | Negative | Unknown | TP | FP | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- |
| cold_start | 0 | 0 | 0 | 0 | 0 | 0 | — |
| compromise_mimic | 5 | 5 | 0 | 0 | 1 | 0 | 100.00% |
| established_seen | 310 | 12 | 282 | 16 | 6 | 4 | 100.00% |
| familiar | 511 | 8 | 436 | 67 | 0 | 7 | 100.00% |
| held_out_account | 7 | 0 | 6 | 1 | 0 | 0 | 100.00% |
| held_out_namespace | 313 | 34 | 242 | 37 | 28 | 16 | 100.00% |
| legitimate_change | 213 | 0 | 213 | 0 | 0 | 13 | 100.00% |
| missing_both | 12 | 1 | 0 | 11 | 1 | 0 | 100.00% |
| missing_browser | 32 | 3 | 18 | 11 | 1 | 6 | 100.00% |
| missing_ip | 35 | 1 | 22 | 12 | 1 | 3 | 100.00% |
| security_scenario | 65 | 65 | 0 | 0 | 53 | 0 | 100.00% |
| stat_available | 516 | 18 | 470 | 28 | 11 | 13 | 100.00% |
| stat_unavailable | 198 | 47 | 84 | 67 | 42 | 9 | 100.00% |
| unfamiliar | 51 | 11 | 28 | 12 | 11 | 6 | 100.00% |

## Controlled challenge — Cold-start and limited history

| Detector | Rows | Positive | Negative | TP | FP | TN | FN | Abstained |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | 14 | 7 | 7 | 4 | 0 | 7 | 3 | 0 |
| B | 14 | 7 | 7 | 4 | 0 | 7 | 3 | 0 |
| C | 14 | 7 | 7 | 5 | 2 | 5 | 2 | 0 |
| any_rule | 14 | 7 | 7 | 1 | 1 | 6 | 6 | 0 |
| any_stat | 14 | 7 | 7 | 0 | 0 | 0 | 0 | 14 |

## Controlled challenge — Missing telemetry and coverage

| Detector | Rows | Positive | Negative | TP | FP | TN | FN | Abstained |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A | 6 | 0 | 6 | 0 | 1 | 5 | 0 | 0 |
| B | 6 | 0 | 6 | 0 | 0 | 6 | 0 | 0 |
| C | 6 | 0 | 6 | 0 | 1 | 5 | 0 | 0 |
| any_rule | 6 | 0 | 6 | 0 | 0 | 6 | 0 | 0 |
| any_stat | 6 | 0 | 6 | 0 | 0 | 4 | 0 | 2 |

## Independent test security episodes

| Detector | Positive episodes | Detected | Episode recall | Median seconds to first flag | Duplicate flags across annotated episodes |
| --- | --- | --- | --- | --- | --- |
| A | 11 | 11 | 100.00% | 0.0000 | 80 |
| B | 11 | 11 | 100.00% | 0.2500 | 70 |
| C | 11 | 11 | 100.00% | 0.0000 | 76 |
| any_rule | 11 | 11 | 100.00% | 1.0000 | 0 |
| any_stat | 11 | 11 | 100.00% | 0.7500 | 20 |
| failed_login_burst | 11 | 0 | 0.00% | — | 0 |
| risk_critical | 11 | 0 | 0.00% | — | 0 |
| risk_high | 11 | 0 | 0.00% | — | 0 |
| risk_medium | 11 | 2 | 18.18% | 1.0000 | 0 |
| stat_frequency | 11 | 10 | 90.91% | 0.7500 | 20 |
| stat_hour | 11 | 8 | 72.73% | 1.0000 | 0 |
| unfamiliar_device | 11 | 11 | 100.00% | 1.0000 | 0 |
| unfamiliar_ip | 11 | 2 | 18.18% | 1.0000 | 0 |

## Matched-population and model comparisons

| Comparison | Validation conclusion | Independent test conclusion | Limitation |
| --- | --- | --- | --- |
| A versus B, security 5% cap | A detected 38 of 53 and B detected 37. False positives were 21 and 1 of 548. The recall-first policy selected A. | A detected 53 of 65 and B detected 48. False positives were 22 and 5 of 554. B had higher native ROC-AUC and a slightly higher AP. | The operating point trades recall for review volume. Final-test ranking does not change the frozen selection. |
| A versus B, behavioural 5% cap | A detected 103 and B detected 96 of 147 with 15 and 16 false positives of 370. | A detected 111 and B detected 117 of 144 with 15 and 22 false positives of 357. | The extension's recall improvement on this test objective came with more legitimate flags. |
| B versus C, security 5% cap | Both detected 37 of 53. C flagged 17 of 548 legitimate rows versus one for B. | C detected 49 of 65 versus 48 for B, with 12 versus five false positives. AP was lower for C. | C adds 392 fitting rows and changes five imputed medians. The difference is a cohort and preprocessing sensitivity check. |
| A versus existing statistical OR | The common validation set included 20 security positives and 465 negatives. A detected eight and flagged 16 negatives. Statistics detected ten and flagged five negatives. | The common test set included 18 security positives and 470 negatives. A detected 11 and flagged 13 negatives. Statistics detected 12 and flagged three negatives. | Native statistics abstained on 32 test rows, and its native decision detected 22 of all 65 positives. The common sample excludes many positive cases. |

On the validation security objective, 1%, 5% and 10% empirical caps allow 5, 27 and 54 false positives among 548 negatives. The behavioural caps allow 3, 18 and 37 among 370 negatives. Model A's test security FPR was 3.97%, with a descriptive row-level Wilson 95% interval of 2.64% to 5.94%. Its test recall was 81.54%, with an interval of 70.45% to 89.11%. The paired test bootstrap used 50 scoped accounts and 300 samples for the security objective. B minus A recall had a 95% percentile interval of −13.46 to −2.86 percentage points, and the FPR difference was −5.05 to −1.25 points. Row-level intervals can understate dependence, and neither interval establishes a production rate.

The extended normal cohort and all-training cohort retain the same 30 columns. Their differing imputation medians cover three recencies, browser conditional frequency and hour mass. Validation median scores were 0.478 for B and 0.462 for C. Test medians were 0.485 and 0.465. Model C's test security AP fell from B's 0.8510 to 0.8303. No causal attribution to contamination alone is warranted.

## Errors and review workload

The report files preserve the first two chronological examples for each class of error and disagreement, along with raw numerical evidence and diagnostic availability. In Model B's frozen security comparison, early false negatives included two compromise mimics, both with familiar-looking visible observations. True positives included combined scenarios with a missing hour measurement on failed targets. An early false positive was a legitimate schedule-change row with a browser novelty finding. Both statistical comparisons were available and non-anomalous on that row. Some early rule disagreements and statistical abstentions occurred in independently annotated failed-burst deviations with unknown security intent. These observations describe available context and do not identify causal model features.

Model A flagged 13 of 213 independently legitimate change rows on test, including four browser replacements, four IP changes, three schedule changes and two ordinary incorrect-password attempts. Across all rows, the frozen A security point generated 197.5 flags per 1,000 observations versus 88.2 for any rule and 64.4 for any statistical comparison. The added ML-only events did not increase the count of detected annotated security episodes. Within independently grouped episodes, ML often repeated evidence already counted at episode level.

All three models produced identical transformed vectors, scores and decisions for the challenge pair with different security labels. A finite score was available for every cold-history and telemetry challenge row. The statistical baselines abstained on all 14 cold-history rows. The ordinary telemetry challenge contained no positive labels, so recall is undefined there. Its six rows can check availability handling and expose a false positive. They cannot establish a cold-start or missing-telemetry operating rate.
