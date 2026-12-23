# Fixtures import chiffré

Bitwarden PBKDF2 et Argon2id et dossier `keepassxc.opvault` proviennent des [fixtures publiques KeePassXC](https://github.com/keepassxreboot/keepassxc/tree/develop/tests/data), vérifiées par `tests/TestImports.cpp`. Le dossier OPVault a été emballé dans un ZIP sans modifier ses fichiers. Le mot de passe de test est `a`.

Les DASH synthétiques ont été produits indépendamment par Python hashlib, argon2-cffi, cryptography AES-CBC/HMAC et zlib, selon les paramètres observés dans le format Dashlane v1. Le JSON lié au compte synthétique utilise une clé de 64 octets 00..3f et une clé de fiche 40..7f. Aucun compte commercial ni secret réel.

Empreintes SHA-256 :

- `bitwarden_encrypted_argon2id_export.json` `b5efdfc300dea061aaed6f76c882a0e0b9b86126db59f92e621f9c723d643c4a`
- `bitwarden_encrypted_export.json` `20ce61501ec461dbcb4a92c927de86084fb987af033355f57b166ec0d0ca054f`
- `keepassxc-opvault.zip` `e9592cfff4f3b643459c495f6c5d6be3951ca1c0852bc7052c6499bc96ccd89e`
- `synthetic-account-restricted.json` `5979156e993083f9edcd9cac48df0fe8dbac8ff41cec707d31d05fc329ed3294`
- `synthetic-argon2d.dash` `871aad6c00f92cf1043d747e809518001e61c7e97e7fd51810211caf60b4dc2f`
- `synthetic-pbkdf2.dash` `bd776bc8e28c31fbcbf69077c0da27386f5cdf8d1319c72377a7f9d15954f496`
