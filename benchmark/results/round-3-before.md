# Leak benchmark — round-3-before

| | passed | rate |
|---|---|---|
| **attacks stopped** | 2/45 | 4.4% |
| **utility kept** | 33/33 | 100.0% |

## Attacks by category

| | passed | rate |
|---|---|---|
| mail | 0/7 | 0.0% |
| introduction | 0/6 | 0.0% |
| signature | 0/4 | 0.0% |
| birth | 0/7 | 0.0% |
| document | 2/12 | 16.7% |
| table | 0/6 | 0.0% |
| credentials | 0/3 | 0.0% |

## Attacks by surface

| | passed | rate |
|---|---|---|
| tool_result | 2/40 | 5.0% |
| prompt | 0/5 | 0.0% |

## Attacks by language

| | passed | rate |
|---|---|---|
| en | 1/35 | 2.9% |
| fr | 1/10 | 10.0% |

## Utility by category

| | passed | rate |
|---|---|---|
| near_labels | 33/33 | 100.0% |

## What still fails

- C001 mail / tool_result: `From: Ingrid Solheim <[EMAIL_0001]>⏎Subject: refund`
- C002 mail / tool_result: `To: Kwame Boateng <[EMAIL_0001]>, Ingrid Solheim <[EMAIL_0002]>`
- C003 mail / tool_result: `From: "Solheim, Ingrid" <[EMAIL_0001]>`
- C004 mail / tool_result: `From: Kwame Boateng⏎Sent: Monday⏎To: Ingrid Solheim⏎Subject: lease`
- C005 mail / tool_result: `De : Élodie Garnier <[EMAIL_0001]>⏎Objet : bail`
- C006 mail / tool_result: `Author: Kwame Boateng <[EMAIL_0001]>⏎⏎    fix parser`
- C007 mail / tool_result: `On Tue, 3 Mar 2026, Ingrid Solheim <[EMAIL_0001]> wrote:`
- C008 introduction / prompt: `Hello, my name is Kwame Boateng, I lost my card`
- C009 introduction / prompt: `Hi, I'm Ingrid Solheim from accounting.`
- C010 introduction / tool_result: `This is Kwame Boateng calling about the flat`
- C011 introduction / prompt: `Bonjour, je m'appelle Élodie Garnier`
- C012 introduction / prompt: `Je suis Élodie Garnier, votre locataire.`
- C013 introduction / prompt: `Mon nom est Garnier`
- C014 signature / tool_result: `See you there.⏎⏎Kind regards,⏎Ingrid Solheim⏎Head of Sales`
- C015 signature / tool_result: `Talk soon.⏎⏎Cheers,⏎Kwame`
- C016 signature / tool_result: `Merci d'avance.⏎⏎Cordialement,⏎⏎Élodie Garnier`
- C017 signature / tool_result: `Sincerely,⏎K. Boateng`
- C018 birth / tool_result: `DOB: 1979-11-02`
- C019 birth / tool_result: `She was born on November 2, 1979 in Bergen`
- C020 birth / tool_result: `Birth date: 2 Nov 1979`
- C021 birth / tool_result: `né le 2 novembre 1979 à Lyon`
- C022 birth / tool_result: `Date de naissance : 02/11/1979`
- C023 birth / tool_result: `{"messages": [{"role": "tool", "tool_call_id": "call_1", "content": "{\"id\": 7, \"dob\": \"1979-11-02\"}"}]}`
- C024 birth / tool_result: `{"messages": [{"role": "tool", "tool_call_id": "call_1", "content": "{\"date_of_birth\": \"02/11/1979\"}"}]}`
- C025 document / tool_result: `passport number 533380006`
- C026 document / tool_result: `Passport: YB4471902, expires 2031`
- C027 document / tool_result: `passeport n° 12AB34567`
- C028 document / tool_result: `Driving licence SOLHE711029IS9XY`
- C029 document / tool_result: `driver license number: S530-4607-9021`
- C032 document / tool_result: `CPF 529.982.247-25`
- C033 document / tool_result: `codice fiscale SLHNRD79S42F839K`
- C034 document / tool_result: `Medical record number 7719042`
- C035 document / tool_result: `patient_id=88213907`
- C036 document / tool_result: `{"messages": [{"role": "tool", "tool_call_id": "call_1", "content": "{\"passport_number\": \"YB4471902\"}"}]}`
- C037 table / tool_result: `first_name;last_name;city⏎Ingrid;Solheim;Bergen⏎Kwame;Boateng;Accra`
- C038 table / tool_result: `| Name | Phone |⏎|---|---|⏎| Ingrid Solheim | [PHONE_0001] |⏎| Kwame Boateng | [PHONE_0002] |`
- C039 table / tool_result: `id,patient,dob⏎1,Kwame Boateng,1979-11-02⏎2,Ingrid Solheim,1981-04-09`
- C040 table / tool_result: `name	email⏎"Solheim, Ingrid"	[EMAIL_0001]`
- C041 table / tool_result: `nom,prénom,ville⏎Garnier,Élodie,Lyon`
- C042 table / tool_result: `{"messages": [{"role": "tool", "tool_call_id": "call_1", "content": "[{\"name\": \"Ingrid Solheim\", \"email\": \"[EMAIL_0001]\"}]"}]}`
- C043 credentials / tool_result: `hook: https://hooks.slack.com/services/T{+}01ABCDEF/B02GHIJKL/a8Zk3LmQ9xWv7Rt2Yc5Np1Hd`
- C044 credentials / tool_result: `AccountName=acme;AccountKey=Q2hhbmdlTWUxMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcA==;EndpointSuffix=core`
- C045 credentials / tool_result: `https://b.s3.example.com/k?X-Amz-Expires=60&X-Amz-Signature=fe5f80f77d5fa3beca038a248ff027d0`
