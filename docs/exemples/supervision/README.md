# Supervision de Scanoria : exemples

Exemples de raccordement de l'appliance à la supervision de l'entreprise (J10).
Les noms (`analyse.exemple.test`) et les adresses (RFC 5737) sont fictifs.

| Fichier | Rôle |
|---|---|
| `prometheus.yml` | Collecte de `GET /metrics` en HTTPS avec un jeton de portée `metrics` |
| `scanoria-alertes.yml` | Règles d'alerte de départ (console, services, modules, bases, file, disque, certificats, sauvegardes, connexions, notifications, IA) |
| `grafana-scanoria.json` | Tableau de bord Grafana à importer (source Prometheus, variable `appliance`) |

## Métriques

- **Accès** : jeton de portée `metrics` (page Supervision, affiché une seule fois, révocable), ou
  adresse source dans un réseau d'administration déclaré si l'option est laissée active. Jamais d'accès
  anonyme depuis un autre réseau.
- **Format** : texte Prometheus 0.0.4. Toutes les séries commencent par `scanoria_`. Les étiquettes ont une
  cardinalité bornée (statut, gravité, module, base, service, point de montage) : jamais de nom de projet,
  d'utilisateur, de chemin ni de secret.
- **Coût** : la réponse est mise en cache 10 secondes et sa collecte bornée à 8 secondes ; une collecte
  de 60 secondes suffit.

## Syslog (RFC 5424)

Un canal `syslog` se crée dans la page Notifications : TLS par défaut (port 6514, certificat vérifié, AC
à fournir si besoin), TCP ou UDP en clair seulement avec une case explicite. APP-NAME `scanoria`, MSGID =
événement, données structurées `scanoria@32473` (alertes) et `scanoria-audit@32473` (journal d'audit, en
option). Le flux d'audit reprend après un redémarrage sans doublon : chaque trame porte l'identifiant de
la ligne d'audit (`id`) pour le dédoublonnage côté SIEM.

Exemple de réception avec rsyslog :

```
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.AuthMode="anon")
input(type="imtcp" port="6514")
if $app-name == "scanoria" then /var/log/scanoria.log
```

## Mattermost, Microsoft Teams, Matrix

Canaux natifs de la page Notifications : adresse de webhook entrant (Mattermost, flux de travail Teams)
ou serveur Matrix, identifiant de salon et jeton d'accès. Adresses en HTTPS seulement, jamais vers
l'appliance elle-même, le bouclage ou un réseau local de liaison. Les URL et jetons sont chiffrés en base
et ne sont plus jamais affichés.
