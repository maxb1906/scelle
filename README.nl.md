# Scellé

> **De toestand van een Windows-computer in enkele seconden vastleggen, zonder eraan te raken.**

[Français](README.md) · **Nederlands** — uitgebreide documentatie in het Frans (`docs/fr`) en het Engels (`docs/en`).

Hulpmiddel van de interventiesuite **[Établi](https://github.com/maxb1906/etabli)** (profiel "Incident", als eerste uitgevoerd
volgens de volgorde van vluchtigheid); blijft ook zelfstandig bruikbaar.

Scellé is een draagbaar Windows-programma (Go + Wails) voor de eerste hulpverlener. Gestart vanaf een USB-stick verzamelt
het **in alleen-lezen** de vluchtige artefacten van een verdachte computer (netwerk, processen, DNS, persistentie,
uitvoeringssporen, logboeken), hasht elk bestand met SHA-256, legt elke actie vast in een geketend logboek en verzegelt
alles in een versleuteld archief (age). Het maakt ook een afdrukbare verzegelingsfiche en een tijdlijn van de laatste 48 uur.

- Interface in het **Frans, Nederlands en Engels** (knoppen FR / NL / EN); de eigen rapporten (fiche, tijdlijn) zijn in het Frans.
- Geen enkele schrijfactie in het register, geen service, stuurprogramma of taak aangemaakt, geen logboek gewijzigd,
  geen netwerkverzoek. Niets wordt op het systeemvolume geschreven: de uitvoer gaat naar de externe drager.
- Een markering ("te controleren", "verdacht") is een hulp bij het sorteren, nooit een oordeel.

```text
E:\scelle.exe                      ← grafische interface (5 schermen)
E:\scelle.exe collect --out E:\ --case 2026-042 --operator "M. Peeters" --reason "antivirusmelding"
E:\scelle.exe verify E:\SCELLE_PC01_20261126-140312Z.scelle --identity analist.agekey
```

Afsluitcodes (contract v2 van de suites): 0 OK · 1 waarschuwingen · 2 problemen · 3 uitvoeringsfout · 4 onderbroken ·
7 verkeerd gebruik. Licentie: GPL-3.0.
