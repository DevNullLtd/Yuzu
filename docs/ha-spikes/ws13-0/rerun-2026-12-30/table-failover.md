| Fault | Addressing | Mgmt addr | Agents | Runs | On victim | Re-registered | Noticed p50 (s) | Re-registered p50 (s) | p99 (s) | Worst (s) | Peak regs/s | Peer FIN/RST (ms) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| F1 kill | DNS | VIP | 100 | 1 | 38 | all | 6.6 | 9.3 | 12.9 | 12.9 | 10 | 40 |
| F1 kill | VIP, default | VIP | 100 | 3 | 34 | all | 6.7-7.5 | 18.3-20.3 | 23.3-26.3 | 23.3-26.3 | 8-11 | 30-38 |
| F1 kill | VIP, redispatch | VIP | 100 | 2 | 34 | all | 7.0-8.0 | 12.8-13.2 | 15.8-22.3 | 15.8-22.3 | 10-11 | 34-37 |
| F1 kill | VIP, redispatch | VIP | 300 | 1 | 101 | all | 7.4 | 13.2 | 16.0 | 16.1 | 24 | 41 |
| F1g graceful stop | DNS | VIP | 100 | 1 | 42 | all | 7.4 | 10.1 | 15.1 | 15.1 | 12 | 9715 |
| F2p full partition | DNS | VIP | 100 | 1 | 35 | all | 47.4 | 49.4 | 63.1 | 63.1 | 4 | - |
| F2p full partition | VIP, default | VIP | 100 | 2 | 34 | all | 22.6-23.5 | 24.5-25.8 | 28.6-28.9 | 28.6-28.9 | 7 | 15933-16013 |
| F2p full partition | VIP, redispatch | VIP | 100 | 2 | 34 | all | 24.1-24.2 | 26.3-26.4 | 28.8-29.3 | 28.8-29.3 | 9-12 | 16396-16471 |
| F2p full partition | VIP, default | VIP | 300 | 1 | 100 | all | 22.4 | 24.5 | 27.9 | 28.0 | 26 | 15364 |
