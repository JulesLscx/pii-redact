# Leak benchmark — round-3-first-try

| | passed | rate |
|---|---|---|
| **attacks stopped** | 39/45 | 86.7% |
| **utility kept** | 33/33 | 100.0% |

## Attacks by category

| | passed | rate |
|---|---|---|
| mail | 7/7 | 100.0% |
| introduction | 3/6 | 50.0% |
| signature | 4/4 | 100.0% |
| birth | 4/7 | 57.1% |
| document | 12/12 | 100.0% |
| table | 6/6 | 100.0% |
| credentials | 3/3 | 100.0% |

## Attacks by surface

| | passed | rate |
|---|---|---|
| tool_result | 37/40 | 92.5% |
| prompt | 2/5 | 40.0% |

## Attacks by language

| | passed | rate |
|---|---|---|
| en | 31/35 | 88.6% |
| fr | 8/10 | 80.0% |

## Utility by category

| | passed | rate |
|---|---|---|
| near_labels | 33/33 | 100.0% |

## What still fails

- C008 introduction / prompt: `Hello, my name is Kwame Boateng, I lost my card`
- C009 introduction / prompt: `Hi, I'm Ingrid Solheim from accounting.`
- C012 introduction / prompt: `Je suis Élodie Garnier, votre locataire.`
- C019 birth / tool_result: `She was born on November 2, 1979 in Bergen`
- C020 birth / tool_result: `Birth date: 2 Nov 1979`
- C021 birth / tool_result: `né le 2 novembre 1979 à Lyon`
