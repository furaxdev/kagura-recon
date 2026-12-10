# kagura-recon

Reconnaissance de failles d'**élévation de privilèges** pour Sony Xperia XZ
(**kagura** / F8331 / F8332) et appareils Android proches.

L'outil lit l'état réel de l'appareil et répond à une seule question :
**ce build est-il encore exposé à une faille connue, et laquelle ?**
Il ne contient **aucun exploit**, ne déverrouille rien et ne modifie rien.

```
$ python recon.py
  ✗ EXPOSÉ       CVE-2019-2215    Bad Binder
        correctif 2018-10 < 2019-10 (faille fermée en 2019-10)
        → root temporaire (lecture/écriture noyau -> shell root, SELinux désactivé)
          PoC : projectzero.github.io/..., github.com/grant-h/qu1ckr00t
```

## Pourquoi cet outil

Sur Android, la grande majorité des « tutos root » échouent pour une raison bête :
le niveau de correctif de sécurité de l'appareil est déjà au-delà de la faille.
Le seul chiffre qui compte est `ro.build.version.security_patch` — et il faut le
comparer à la date de correction de chaque CVE.

## Ce que l'outil affiche

| Section | Contenu |
|---|---|
| Appareil | modèle, nom de code, puce, Android, build, **niveau de correctif**, noyau, architecture |
| Bootloader | `ro.boot.verifiedbootstate`, `ro.boot.flash.locked` — l'état réel du verrou |
| Failles | verdict par CVE : `EXPOSÉ` / `corrigé` / `inapplicable` / `inconnu`, avec la raison chiffrée |
| Procédure | l'ordre des opérations, avec les commandes exactes |
| Limites | ce que l'exploitation d'un noyau donne… et ce qu'elle ne donne pas |

## Installation

Aucune dépendance : Python 3.8+ et `adb` pour le mode USB.

**Windows** — télécharger les *Platform Tools* Android, décompresser dans
`C:\platform-tools`, puis :

```bat
set PATH=%PATH%;C:\platform-tools
adb devices
```

**Linux/macOS** — `sudo apt install android-tools-adb` (ou équivalent), ou le même
dossier Platform Tools.

Sur le téléphone : *Options développeur* → **Débogage USB**, puis accepter la
fenêtre d'autorisation à la première connexion.

## Usage

```bash
python recon.py                     # appareil branché
python recon.py --demo              # exemple Xperia XZ / Android 8.0 / 41.3.A.2.192
python recon.py --props dump.txt    # analyse hors ligne d'un getprop
python recon.py --serial CB512ABCDE # plusieurs appareils
python recon.py --json out.json --md rapport.md
```

Options : `--adb <chemin>`, `--catalog <fichier.json>`, `--serial`, `--json`, `--md`.

## Ajouter une faille

Tout est dans `cves.json` : une entrée par CVE, avec `fixed_patch` (premier bulletin
Android qui ferme la faille), `kernels`, `arch`, l'effet obtenu et les sources.
Le programme compare simplement `fixed_patch` au niveau de correctif de l'appareil.
Aucune ligne de code à toucher.

```json
{
  "id": "CVE-XXXX-YYYY",
  "name": "Nom d'usage",
  "component": "binder",
  "type": "use-after-free",
  "effect": "root temporaire",
  "fixed_patch": "2019-10",
  "kernels": ["4.4"],
  "arch": ["arm64-v8a"],
  "notes": "ce qu'il faut adapter",
  "sources": ["https://…"]
}
```

## La vérité sur le résultat

- **Root temporaire, oui.** Une faille noyau donne `uid=0` jusqu'au redémarrage,
  avec SELinux désactivé. C'est suffisant pour lire le système, désinstaller des
  paquets pour tous les utilisateurs, dumper des partitions.
- **Root permanent, non.** Magisk exige une image de boot patchée, donc un
  **bootloader déverrouillé**. Sur un appareil dont le menu service affiche
  `Bootloader unlock allowed: No`, il n'y a pas de contournement logiciel.
- **Les offsets** d'un PoC sont propres à un noyau : il faut les recalculer depuis
  les sources publiées par le constructeur. C'est le vrai travail.
- **Un crash de noyau** redémarre l'appareil, et peut corrompre des données.
  Sauvegarder avant, ailleurs que sur le téléphone.

## Portée

Outil destiné à un appareil que tu possèdes, pour en comprendre le verrouillage.
Il n'embarque ni exploit prêt à l'emploi, ni contournement de verrouillage réseau.

## État de test

Vérifié en mode démo, en mode USB (adb simulé) et sur un dump de propriétés au
correctif postérieur à la faille (verdict bascule bien en `corrigé`).
Non testé sur un appareil physique.
