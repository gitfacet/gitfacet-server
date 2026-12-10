# Politique de sécurité

## Signaler une faille

Ne pas ouvrir de ticket public. Utiliser le signalement privé de GitHub : onglet **Security** de
ce dépôt, puis **Report a vulnerability**. Le rapport n'est visible que des mainteneurs.

Indiquer si possible : la version ou l'empreinte de l'image concernée, les réglages utiles
(sans secret), les étapes pour reproduire et l'effet observé.

Nous accusons réception sous 5 jours ouvrés et tenons l'auteur du rapport informé jusqu'au
correctif. Merci de nous laisser le temps de corriger avant toute publication.

## Versions suivies

Les correctifs de sécurité sont publiés sur la branche `main` et dans l'image
`ghcr.io/gitfacet/gitfacet-server:latest`. Les versions étiquetées plus anciennes ne reçoivent
pas de correctif : mettre à niveau.

## Ce qui relève de cette politique

- Lecture ou écriture d'un fichier, d'un historique ou d'un message de commit sans en avoir le
  droit (contournement des fichiers de droits).
- Contournement de l'identité (jeton accepté à tort, usurpation).
- Fuite d'un secret de la passerelle (jeton amont, jetons des utilisateurs).
- Faille de la CLI `gfct` (jeton envoyé à la mauvaise adresse, fichier de jetons lisible par un
  autre compte).
- Faille de la chaîne de publication de ce dépôt (image publiée qui ne correspond pas au code).

`IDENTITY_PROVIDER=dev` n'authentifie personne, par conception : ce mode sert au développement
local et ne doit jamais être exposé.

## Vérifier ce que vous installez

Chaque image publiée porte une attestation de provenance signée, liée à ce dépôt et au commit
construit. La commande de vérification est dans le `README.md`.
