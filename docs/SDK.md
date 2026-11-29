<!--
SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Vincent Tisseront
-->

# SDK de scanner et catalogue privé (F15)

*English version below.*

Le SDK `scanoria-sdk` sert à empaqueter un **scanner maison** pour Scanoria, puis à le publier dans un **catalogue privé** signé par une clé de l'entreprise. Il est versionné avec l'appliance, et un administrateur le télécharge depuis la console : **Catalogue → Catalogues privés → Télécharger le SDK**. Le fichier `scanoria-sdk.sh` est un installateur POSIX qui écrit `scanoria-sdk-<version>/`. Il contient :

- le script ;
- les schémas des manifestes ;
- cette documentation ;
- une copie de l'index officiel installé (`official-index.json`).

Le SDK a besoin de :

- `python3` avec PyYAML ;
- `openssl` 3 ;
- `zstd` ;
- `podman` ou `docker` pour la commande `test`.

## Principes

- **Même format que le catalogue officiel.** Un module privé est un manifeste `module.yaml` validé par le même schéma. Ses sorties suivent le même contrat (G2) et il livre un banc d'essai piégé (F12). Dans la console, il suit le même cycle de vie : contrôle des ressources, dépendances (G1), banc d'essai à l'installation, mise à jour et retrait.
- **Une clé par catalogue.** L'index privé est vérifié **uniquement** par la clé publique Ed25519 déclarée pour ce catalogue. La clé officielle n'est jamais remplacée, et elle n'est jamais acceptée comme clé d'un catalogue privé.
- **Identifiants réservés.** Un module privé ne peut pas porter l'identifiant d'un module officiel, ni celui d'un module d'un autre catalogue privé. Il est affiché avec l'origine `private:<nom>`.
- **Aucune clé privée ne passe par l'appliance.** Le SDK ne génère jamais de clé et ne la conserve pas. La console refuse une clé privée collée par erreur.
- **Pas de packs** dans un catalogue privé en 0.10.

## Exemple complet : `demo-eval`

L'exemple `tools/sdk/example/demo-eval` (dans le dépôt) signale les appels à `eval()` dans le JavaScript. Il utilise busybox, épinglée par empreinte, et un court programme awk qui écrit directement du SARIF 2.1.0. Il passe `validate` et `test` en CI (`tests/b48-catalogue-prive.sh`).

### 1. Créer la clé de l'entreprise (une seule fois, hors de l'appliance)

```sh
openssl genpkey -algorithm ed25519 -out entreprise.key   # à garder hors ligne
openssl pkey -in entreprise.key -pubout -out entreprise.pub
```

### 2. Écrire le module

```sh
scanoria-sdk-0.10.0/scanoria-sdk init mon-scanner --id mon-scanner --name "Mon scanner"
```

Le squelette contient :

- `module.yaml` ;
- `image/Containerfile`, `image/scan.sh` et `image/sarif.awk` (convertisseur SARIF) ;
- un banc d'essai `testbed/` avec un cas piégé.

Construisez puis poussez l'image dans votre registre. Reportez ensuite son empreinte dans `image:` (`…@sha256:<64 hex>`) : `validate` refuse l'empreinte factice du squelette.

### 3. Valider et tester

```sh
scanoria-sdk validate demo-eval --official scanoria-sdk-0.10.0/official-index.json
scanoria-sdk test demo-eval            # conteneur confiné, comme sur l'appliance
```

`validate` vérifie :

- le manifeste contre le schéma ;
- le contrat de sortie (SARIF 2.1.0 ou CycloneDX) ;
- la présence du banc d'essai et des cas attendus ;
- l'absence de lien symbolique dans le banc ;
- les dépendances et les identifiants réservés (avec `--official`).

`test` lance l'image sur le banc d'essai dans un conteneur jetable, avec les mêmes options que sur l'appliance (§ 6.4) :

- `--network=none` ;
- `--read-only`, avec les sources en lecture seule sur `/src` ;
- `--cap-drop=ALL` et `no-new-privileges` ;
- un utilisateur non root ;
- des limites de mémoire, de CPU et de PIDs.

Il valide ensuite la sortie et compare les résultats aux cas attendus.

### 4. Empaqueter et signer

```sh
scanoria-sdk pack demo-eval --version 1 --out index-prive --official scanoria-sdk-0.10.0/official-index.json
scanoria-sdk sign index-prive --key entreprise.key --pubout entreprise.pub --tar index-prive.tar
```

`pack` écrit :

- `catalog-index.json`, au même format que l'index officiel ;
- les archives des bancs d'essai ;
- `SHA256SUMS`.

`sign` signe `SHA256SUMS` avec votre clé (`SHA256SUMS.sig`, Ed25519 brut), puis revérifie la signature et toutes les empreintes. Il affiche aussi la **clé publique et son empreinte** (SHA-256 des 32 octets de la clé). La clé doit être **hors** du répertoire publié. Chaque nouvelle publication prend un numéro `--version` plus grand, car un index en recul est refusé.

### 5. Publier dans l'appliance

1. **Catalogue → Catalogues privés → Ajouter** : saisissez le nom (`entreprise`), collez `entreprise.pub`, puis cliquez sur **Calculer l'empreinte**. Comparez l'empreinte affichée avec celle qu'a donnée `sign`, **par un autre canal**, puis confirmez.
2. Choisissez la source :
   - **en ligne** : déposez le contenu de `index-prive/` sur un serveur HTTPS (par exemple `https://catalogue.exemple.test/scanoria/`) et donnez cette adresse. L'appliance le récupère chaque jour ;
   - **hors ligne** : **Téléverser un index signé**, avec `index-prive.tar`.
3. Le service système vérifie la signature avec la clé du catalogue seulement, ainsi que les empreintes, les schémas, les images épinglées, les identifiants et la version. Il publie ensuite l'index de façon atomique, à côté de l'index officiel. Les modules apparaissent dans le catalogue avec l'origine `private:entreprise`.

Un catalogue privé ne peut être **ni désactivé ni retiré** tant qu'un module installé en vient : la console liste ces modules. Un changement de clé, ou un index en erreur, envoie une alerte `appliance.alert` aux administrateurs.

### Codes de refus (`E_PRIVCAT_*`)

| Code | Cause |
|---|---|
| `E_PRIVCAT_SIGNATURE` | signature invalide pour la clé de ce catalogue |
| `E_PRIVCAT_CHECKSUM` | empreinte d'un fichier incorrecte |
| `E_PRIVCAT_SCHEMA` | index ou manifeste hors du schéma, ou pack présent |
| `E_PRIVCAT_IMAGE` | image sans empreinte `@sha256:` |
| `E_PRIVCAT_OFFICIAL_ID` | identifiant d'un module officiel |
| `E_PRIVCAT_CONFLICT` | identifiant d'un module d'un autre catalogue privé |
| `E_PRIVCAT_VERSION` | version en recul, ou contenu différent sous le même numéro |
| `E_PRIVCAT_TESTBED` | banc d'essai absent ou incorrect |
| `E_PRIVCAT_SOURCE` / `E_PRIVCAT_ARCHIVE` | index injoignable, ou archive illisible |
| `E_PRIVCAT_KEY` | clé invalide, ou clé officielle |
| `E_PRIVCAT_IN_USE` | retrait bloqué par un module installé |

---

# Scanner SDK and private catalog (F15)

The `scanoria-sdk` SDK packages an **in-house scanner** for Scanoria and publishes it in a **private catalog** signed by an enterprise key. It is versioned with the appliance. An administrator downloads it from the console: **Catalog → Private catalogs → Download the SDK**. The file `scanoria-sdk.sh` is a POSIX installer that writes `scanoria-sdk-<version>/`. It contains:

- the script;
- the manifest schemas;
- this documentation;
- a copy of the installed official index (`official-index.json`).

The SDK needs:

- `python3` with PyYAML;
- `openssl` 3;
- `zstd`;
- `podman` or `docker` for the `test` command.

## Principles

- **Same format as the official catalog.** A private module is a `module.yaml` manifest validated by the same schema. Its outputs follow the same contract (G2), and it ships a trapped testbed (F12). In the console it follows the same lifecycle: resource check, dependencies (G1), testbed at install, update and removal.
- **One key per catalog.** The private index is verified **only** by the Ed25519 public key declared for that catalog. The official key is never replaced, and it is never accepted as the key of a private catalog.
- **Reserved ids.** A private module cannot use the id of an official module, nor the id of a module from another private catalog. It is shown with the origin `private:<name>`.
- **No private key goes through the appliance.** The SDK never generates a key and never stores one. The console refuses a private key pasted by mistake.
- **No packs** in a private catalog in 0.10.

## Complete example: `demo-eval`

The example `tools/sdk/example/demo-eval` (in the repository) reports `eval()` calls in JavaScript. It uses busybox, pinned by digest, and a short awk program that writes SARIF 2.1.0 directly. It passes `validate` and `test` in CI (`tests/b48-catalogue-prive.sh`).

1. Create the enterprise key once, outside the appliance:

   ```sh
   openssl genpkey -algorithm ed25519 -out entreprise.key
   openssl pkey -in entreprise.key -pubout -out entreprise.pub
   ```

2. Scaffold a module:

   ```sh
   scanoria-sdk init my-scanner --id my-scanner
   ```

   The skeleton holds the manifest, the `image/` folder (Containerfile, scan script, SARIF converter) and a trapped `testbed/`. Build and push the image, then put its digest in `image:`. `validate` refuses the placeholder digest of the skeleton.

3. Check the module:
   - `scanoria-sdk validate <dir> --official official-index.json` checks the schema, the output contract, the testbed, the dependencies and the reserved ids.
   - `scanoria-sdk test <dir>` runs the testbed in a disposable confined container, with the same options as the appliance (§ 6.4), then compares the results with the expected cases.

4. Package and sign:

   ```sh
   scanoria-sdk pack <dirs> --version N --out index-prive
   scanoria-sdk sign index-prive --key entreprise.key --tar index-prive.tar
   ```

   `sign` signs `SHA256SUMS`, checks everything again, and prints the public key and its fingerprint. The key must sit outside the published folder. Each new publication needs a greater `--version`.

5. Publish:
   1. In **Catalog → Private catalogs → Add**, paste `entreprise.pub` and click **Compute the fingerprint**. Compare it with the one printed by `sign`, over another channel, then confirm.
   2. Either give the HTTPS address where `index-prive/` is served (fetched daily), or **upload** `index-prive.tar` (offline).
   3. The system service verifies the index with that catalog key only, then publishes it atomically next to the official index.

A private catalog cannot be disabled or removed while an installed module comes from it. A key change, or an index in error, sends an `appliance.alert` to administrators. The refusal codes are listed in the table above.
