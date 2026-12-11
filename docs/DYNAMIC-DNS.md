# Dynamic DNS für HAOS (IPv4)

Dynamic DNS hält einen Hostnamen auf der aktuellen öffentlichen IPv4 des
Heimanschlusses. Es schaltet weder Fernwartung ein noch öffnet es einen Port.
Es ersetzt keine VPN-Verbindung, Zugriffsfreigabe oder Geräteauthentifizierung.

Der optionale HAOS-Timer unterstützt Dynu sowie DuckDNS. Der gewählte Anbieter
erkennt die IPv4 der ausgehenden HTTPS-Verbindung. Dynamische IPv6-Einträge
werden nicht geändert. Der HAOS-Rechner muss also über genau
den Anschluss online sein, dessen Adresse aktualisiert werden soll. Bei
ausgeschaltetem Rechner aktualisiert dieser Timer nichts. Falls der Router
einen passenden DDNS-Anbieter unterstützt, ist er für Aktualisierungen bei
ausgeschaltetem HAOS die bessere Stelle. Nur **einen** Updater pro Hostnamen
verwenden, besonders bei einem VPN mit eigener Standardroute.

## Einrichtung durch den Eigentümer am HAOS-Rechner

1. Für Dynu eine kostenlose Anbieter-Subdomain und ein separates
   **IP Update Password** (nicht das Kontopasswort) anlegen. Den Zugang nur
   am HAOS-Rechner hinterlegen, nie in Git, Chat oder Umgebungsvariablen.
2. Unter `/etc/haos/ddns/` drei root-eigene, nur für root lesbare Dateien
   hinterlegen: `provider` enthält `dynu`, `hostname` den vollständigen
   DNS-Namen, `token` das separate IP Update Password. Für DuckDNS stattdessen
   `duckdns` als Anbieter und den DuckDNS-Token verwenden. Ohne Anbieterdatei
   erfolgt kein Update. Systemd reicht das Geheimnis als Dienst-Credential
   weiter; es steht weder in Prozessargumenten noch in Statusmeldungen.
3. Bewusst aktivieren: `sudo systemctl enable --now haos-ddns.timer`. Sofort
   einmal abgleichen: `sudo systemctl start haos-ddns.service`.
   `journalctl -u haos-ddns.service` zeigt nur den Status, keine IP oder Tokens.
4. Zum Abschalten: `sudo systemctl disable --now haos-ddns.timer`.
   Der bisherige DNS-Eintrag bleibt bestehen. Der Timer wartet zwischen
   Versuchen mindestens zehn Minuten.

Für spätere Android-Live-Steuerung sind Live-Bild und Eingaben getrennt zu
autorisieren. Den vorhandenen Beobachtungsserver nicht öffentlich weiterleiten.
Updates per IPv6 sind nicht Teil dieser Integration.
