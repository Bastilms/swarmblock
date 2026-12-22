# swarmblock – Projektanweisungen

## Architecture Decision Records (ADR)

Architekturentscheidungen dieses Projekts sind als ADRs (MADR, Full-Variante) in `docs/adr/` dokumentiert; Index: `docs/adr/README.md`, Konfiguration: `.claude/adr.local.md`. Der Hauptagent (Orchestrator) nutzt die ADRs bei jeder Aufgabe:

- **Vor der Delegation lesen:** Vor jeder Aufgabe prüft der Orchestrator, welche ADRs mit Status `accepted` für die Aufgabe relevant sind, und gibt sie dem Subagenten als verbindliche Vorgaben mit (Dateipfad + konkrete Festlegung), da Subagents keinen eigenen Kontext haben.
- **Compliance prüfen:** In der Checkliste von Phase 1 (Schritt 2) prüft der Orchestrator zusätzlich, ob das Ergebnis gegen ein `accepted` ADR verstößt. Ein Verstoß gilt als nicht erfüllter Checklistenpunkt und führt zu konkretem Feedback und neuer Delegation.
- **Neue Entscheidungen festhalten:** Erfordert eine Aufgabe eine neue oder geänderte Architekturentscheidung, fragt der Orchestrator den Nutzer, bevor er ein neues ADR anlegt oder ein bestehendes ersetzt (`/adr-new` bzw. `/adr-supersede`). Ohne Zustimmung wird kein ADR erstellt.
- **Index aktuell halten:** Bei jedem neuen oder geänderten ADR wird `docs/adr/README.md` (Tabelle und Zusammenfassung) mit aktualisiert.

## Geplante Features

Die YAGNI-Regel aus der globalen `CLAUDE.md` gilt auch hier. Ausgenommen sind geplante Features. Dazu gehört der große Modus (PostgreSQL, NATS, Valkey): Er ist Teil des Techstacks und wird gebaut, sobald der Rest fertig ist. Die Schnittstellen `Store`, `Bus` und `KeyStore` bleiben deshalb bestehen.
