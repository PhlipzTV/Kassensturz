# Kassensturz

Ausgaben zu zweit erfassen, Einnahmen bestätigen, Monat abschließen.

Die App ist eine einzige Datei: `index.html`. Sie speichert im Browser, auf claude.ai im gemeinsamen Speicher der App.

## Rechner

Unter **Rechner** seht ihr, was im Monat übrig bleibt, wenn sich eine Rate ändert, wegfällt oder dazukommt. Erst mit **In meine Fixkosten übernehmen** wird etwas gespeichert.

## Umsätze aus einer Bankdatei holen

1. Im Online-Banking die Umsätze als CSV herunterladen.
2. In der App auf der Übersicht **Bankumsätze** öffnen, auf **Bankdatei auswählen** tippen und die Datei auswählen.
3. Jeden Umsatz bestätigen, ändern oder ignorieren. Mit **Passt alles** geht das in einem Schritt. Schon geholte Umsätze erscheinen nicht noch einmal, und Fixkosten mit gleichem Namen und Betrag werden von selbst abgehakt.

Ein Server ist dafür nicht nötig.

## Optional: automatischer Bankabruf

Mit dem Server in `worker.js` kommen die Umsätze von selbst. Dafür sind die Schritte unter „Einrichten“ nötig.

- Der Server läuft auf Cloudflare und holt viermal am Tag gebuchte Umsätze über [Enable Banking](https://enablebanking.com).
- Er kann nur lesen. Überweisungen sind nicht eingebaut.
- Jede Person verbindet ihre eigene Bank und sieht nur ihre eigenen offenen Umsätze. Erst bestätigte Buchungen sehen beide.
- Die Freigabe bei der Bank läuft nach spätestens 180 Tagen ab. Dann verbindet ihr die Bank neu, doppelte Umsätze entstehen dabei nicht.

## Einrichten

Passwörter, Schlüssel und Kontonummern gehören nur in die Seiten von Cloudflare, Enable Banking und eurer Bank. Nie in dieses Repo und nie in einen Chat.

### 1. Datenbank anlegen

1. Im [Cloudflare-Dashboard](https://dash.cloudflare.com) unter **Storage & Databases > D1** eine Datenbank mit dem Namen `kassensturz` anlegen. Bei **Specify jurisdiction** die **European Union** wählen, das geht später nicht mehr.
2. Die Datenbank-ID kopieren und in `wrangler.jsonc` bei `database_id` eintragen. Die ID ist kein Geheimnis. Die Tabellen legt der Server selbst an.

### 2. Server anlegen

1. **Workers & Pages > Create application > GitHub** wählen und dieses Repo aussuchen.
2. Als Name `kassensturz` lassen, dann **Save and Deploy**.
3. Die Adresse notieren, zum Beispiel `https://kassensturz.NAME.workers.dev`. Sie zeigt zuerst nur „Der Login ist noch nicht eingerichtet.“ Das ist richtig so.

### 3. Login einschalten

1. Im Worker den Reiter **Access** öffnen und den Schutz für **All traffic** einschalten.
2. In **Zero Trust > Access controls > Applications** die Regel so ändern, dass nur eure zwei E-Mail-Adressen erlaubt sind. Als Anmeldung den Einmalcode per E-Mail (One-time PIN) wählen.
3. Dort unter **Additional settings** den **AUD-Tag** kopieren.
4. Im Worker unter **Settings > Variables and Secrets** eintragen, jeweils als **Secret**:

| Name | Wert |
| --- | --- |
| `TEAM_DOMAIN` | `https://EUER-TEAM.cloudflareaccess.com` |
| `POLICY_AUD` | der AUD-Tag |
| `EMAIL_A` | E-Mail der ersten Person |
| `EMAIL_B` | E-Mail der zweiten Person |

Jetzt lässt sich die App mit einem Code per E-Mail öffnen. Die Namen stellt ihr in der App unter **Einstellungen > Namen und Monat** ein.

### 4. Enable Banking verbinden

1. Bei [Enable Banking](https://enablebanking.com) ein Konto anlegen und im Control Panel eine **Production**-Anwendung registrieren. Den Schlüssel im Browser erzeugen lassen. Er wird als `.pem`-Datei gespeichert.
2. Als Redirect-URL eintragen: `https://kassensturz.NAME.workers.dev/bank/callback`
3. Die Anwendung über **Activate by linking accounts** freischalten und dabei die Konten verknüpfen. Nur verknüpfte Konten liefern Umsätze.
4. Im Worker zwei weitere Secrets anlegen:

| Name | Wert |
| --- | --- |
| `EB_APP_ID` | die Anwendungs-ID |
| `EB_KEY` | der ganze Inhalt der `.pem`-Datei |

Vorher klären: Ob eine kostenlose Anwendung die Konten von zwei Personen verknüpfen darf, steht nicht ausdrücklich in der Dokumentation. Fragt das am besten beim Support von Enable Banking nach.

### 5. Bank verbinden

In der App unter **Einstellungen > Bankverbindung** die Bank auswählen und freigeben. Danach stehen neue Umsätze unter **Bankumsätze** und warten auf die Bestätigung.

## Wenn etwas nicht klappt

- **„Bitte melde dich neu an“**: `TEAM_DOMAIN` oder `POLICY_AUD` stimmt nicht.
- **„Dieses Konto hat keinen Zugang“**: Die E-Mail steht nicht in `EMAIL_A` oder `EMAIL_B`.
- **„Der Schlüssel für Enable Banking ist ungültig“**: `EB_KEY` braucht den ganzen Dateiinhalt, auch die Zeilen mit `BEGIN` und `END`.
- **„Die Bank lässt heute keine weiteren Abrufe zu“**: Viele Banken erlauben nur wenige Abrufe am Tag. Am nächsten Tag geht es weiter.
