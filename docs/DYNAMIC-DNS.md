# Dynamic DNS für HAOS (IPv4)

Dynamic DNS hält einen Hostnamen auf der aktuellen öffentlichen IPv4 des
Heimanschlusses. Es schaltet weder Fernwartung ein noch öffnet es einen Port.
Es ersetzt keine VPN-Verbindung, Zugriffsfreigabe oder Geräteauthentifizierung.

Der optionale HAOS-Timer unterstützt zunächst DuckDNS. DuckDNS erkennt die
IPv4 der ausgehenden HTTPS-Verbindung. Der HAOS-Rechner muss also über genau
den Anschluss online sein, dessen Adresse aktualisiert werden soll. Bei
ausgeschaltetem Rechner aktualisiert dieser Timer nichts. Falls der Router
einen passenden DDNS-Anbieter unterstützt, ist er für Aktualisierungen bei
ausgeschaltetem HAOS die bessere Stelle. Nur **einen** Updater pro Hostnamen
verwenden, besonders bei einem VPN mit eigener Standardroute.

## Einrichtung durch den Eigentümer am HAOS-Rechner

1. Einen DuckDNS-Namen registrieren. Die folgenden Werte nicht in Git, Chat oder
   Umgebungsvariablen ablegen.
2. Unter `/etc/haos/ddns/` zwei root-eigene, nur für root lesbare Dateien
   hinterlegen: `hostname` enthält genau den Namen (wahlweise mit
   `.duckdns.org`), `token` den DuckDNS-Token. Systemd reicht den Token als
   Dienst-Credential weiter; er erscheint nicht in Prozessargumenten oder
   den Statusmeldungen.
3. Bewusst aktivieren: `sudo systemctl enable --now haos-ddns.timer`. Sofort
   einmal abgleichen: `sudo systemctl start haos-ddns.service`.
   `journalctl -u haos-ddns.service` zeigt nur den Status, keine IP oder Tokens.
4. Zum Abschalten: `sudo systemctl disable --now haos-ddns.timer`.
   Der bisherige DNS-Eintrag bleibt bestehen.

Für spätere Android-Live-Steuerung sind Live-Bild und Eingaben getrennt zu
autorisieren. Den vorhandenen Beobachtungsserver nicht öffentlich weiterleiten.
IPv6 und mehrere Anbieter sind in dieser ersten Integration nicht enthalten.
