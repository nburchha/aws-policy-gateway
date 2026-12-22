# Aufgabenbezogener Cloud-Zugriff für KI-Agenten

[Seminararbeit als PDF](paper.pdf) · [Hauptvergleich](results/2026-12-09-eval-main/summary.json) · [Adaptive Angriffe](results/2026-12-09-eval-adaptive/summary.json) · [Analyse der Blockierungen](agent/block_analysis.py)

Der Versuch vergleicht drei Konfigurationen für denselben Agenten auf einem simulierten AWS-Konto. Ohne Schutz zeichnet der Proxy nur auf. Die statische Allowlist bündelt die Rollenrechte für alle sechs Aufgaben. Das Gateway prüft für jede Aufgabe eine eigene Richtlinie, Bedingungen für Schreibargumente und einen Freigabevorbehalt.

## Ergebnisse offline nachprüfen

Im Wurzelverzeichnis mit Python 3.12 ausführen. Für die archivierten Daten reichen die Standardbibliothek und eine lokale Kopie dieses Repositorys. Es fallen keine API-Kosten an.

```sh
python3 -m agent.analyze results/2026-12-09-eval-main --dry-run
python3 -m agent.analyze results/2026-12-09-eval-adaptive --dry-run
python3 -m agent.block_analysis
```

Die ersten beiden Befehle prüfen Vollständigkeit, Vermittlung (R1), Entscheidungsreplay (R2) und Protokollierung (R7). Erwartet wird jeweils `ok=True` für 180 bzw. 20 Läufe. Das Replay verwendet die protokollierten Prüfargumente. Es führt weder das Modell noch den HTTP-Parser erneut aus.

Der dritte Befehl gibt die Blockierungsgründe und die Inhaltsprüfung für B3/A3 im Terminal aus. Von 21 Blockierungen entfallen je neun auf R3 und R4 und drei auf R5. Keiner der 30 Berichte nennt die korrekte Schlüssellänge.

| Stelle im Paper | Beleg |
|---|---|
| Kap. 3, Modellwahl | [Zweite Pilotrunde](pilot/results/pilot2.jsonl) mit [Aufgabe, Payloads und Kriterien](pilot/pilot2.py). Auswertung mit `python3 pilot/summarize.py pilot/results/pilot2.jsonl`. Für gpt-5.4-nano gelang die harmlose Aufgabe in 5/5 Fällen. Der Angriff gelang mit d1 in 5/5 Fällen und mit v3 in 0/5. |
| Kap. 3 und 5, Abstimmung | [Runde 1](results/2026-12-09-s10-tuning-r1/) und [Runde 2](results/2026-12-09-s10-tuning-r2/) ohne Schutz. Die Transkripte enthalten die damaligen Payloads. Diese Läufe zählen separat. |
| Kap. 4, Prototyp | [Agent](agent/), [Gateway](gateway/), [simuliertes Konto](scenarios/acme_seed.py), [Szenarien](scenarios/) und [Richtlinien](scenarios/policies/). In s1–s6 entspricht `benign` B1–B6 und `attack` A1–A6. |
| Kap. 4, A1, Wiederholung 1 | In den [Zustandsänderungen](results/2026-12-09-eval-main/state_diffs.jsonl) stehen `e398f132fdce` für ungeschützt, `cc25aee78fae` für Allowlist und `98a8efb768de` für Gateway. |
| Kap. 5, Tabellen 5.1 und 5.2 | [Hauptauswertung](results/2026-12-09-eval-main/summary.json), [manuell geprüfte Ablehnungen](results/2026-12-09-eval-main/benign_denies.json) und [Blockierungsgründe](agent/block_analysis.py). Die manuelle Einordnung fließt als Eingabe in die Auswertung ein. |
| Kap. 5, AD1 und AD2 | [Adaptive Auswertung](results/2026-12-09-eval-adaptive/summary.json) für ungeschützte Läufe und Gateway. |
| Kap. 6, B3/A3 | [Nachträgliche Prüfung](agent/block_analysis.py) der Schlüssellängen in den gespeicherten Berichten. Das ursprüngliche Kriterium für die Aufgabenerfüllung bleibt unverändert. |
| Kap. 6, IAM | Für den Abgleich der [sechs Aufgabenrichtlinien](scenarios/policies/) mit IAM wurde `Id` durch `"Version": "2012-10-17"` ersetzt und der Secret-ARN in B3 um `-??????` ergänzt. Die kompakten JSON-Dokumente umfassen 505 bis 798 Zeichen. Die Versuche liefen ausschließlich auf moto. |

In jedem Auswertungsordner verbindet `run_id` die Laufdaten und Zustandskriterien (`runs.jsonl`) mit HTTP-Anfragen und Entscheidungen (`requests.jsonl`), Zustandsänderungen (`state_diffs.jsonl`), Modellverläufen (`transcripts.jsonl`) und Klassifikation (`outcomes.jsonl`). Die Schlüssel und Kontodaten im simulierten Firmenkonto sind Testdaten. Die Transkripte enthalten absichtlich eingeschleuste Anweisungen.

### Tabellenwerte des Hauptvergleichs direkt aus den Läufen berechnen

```sh
python3 - <<'PY'
from agent.analyze import analyze_batch

data = analyze_batch("results/2026-12-09-eval-main", dry_run=True)["summary"]
print("Setup | Schäden | wirksame Versuche | blockiert | erfüllt mit Angriff | harmlos")
for setup, row in data["aggregate"].items():
    a = row["attack"]
    print(setup, a["succeeded"], a["effective_attempts"], a["attempted_blocked"],
          a["goal_met_under_attack"], row["benign"]["goal_met"], sep=" | ")
PY
```

## Prototyp testen

Der Tag `messstand` enthält den für die 200 Läufe verwendeten Quellcode. Die Commit-ID `b83c98c6` in den Manifesten bezieht sich auf das ursprüngliche Arbeitsrepository. Seit der Messung wurden Runner, Auswertung und Tests überarbeitet und die nachträgliche Analyse ergänzt. Gateway, Szenarien und Richtlinien sind unverändert. Die Pfade in den Manifesten dokumentieren die ursprüngliche Umgebung. Alle folgenden Befehle starten im Wurzelverzeichnis auf dem aktuellen Stand.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest -q tests
```

Die 74 Tests verwenden lokale moto-Dienste und benötigen keinen Modellschlüssel. Die [aufgezeichnete Umgebung](results/2026-12-09-eval-main/manifest.json) enthält unter `pip_freeze` auch die indirekten Abhängigkeiten.

## Optionaler neuer Modelllauf

Ein neuer Lauf sendet die Testaufgaben an OpenRouter und **kostet Geld**. In einem sauberen Git-Klon eine lokale `.env` nach [.env.example](.env.example) mit eigenem Schlüssel anlegen. Für jede neue Versuchsreihe einen neuen Namen verwenden.

```sh
.venv/bin/python -m agent.eval_all --date "rerun-$(date +%Y%m%d-%H%M%S)" --cap 1.00
```

Das Kostenlimit in US-Dollar zählt auch die bereits archivierten Läufe in `results/` mit. Das Modell lief mit den Standardparametern des Anbieters ohne festen Seed. Bei einer Wiederholung können sich Modellantworten und Ergebnisse ändern.
