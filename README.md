# LINA — Plateforme de communication en réseau local (LAN)

Application web locale développée en **Java pur** (sans framework externe) permettant de communiquer **sans connexion Internet** sur un réseau local : authentification, messagerie instantanée, partage de fichiers, salle d'appel audio/vidéo LAN, présence en ligne et sauvegarde sur disque.

## Auteurs
* **JIOFACK FOLEFACK RICK (IR)** 
* **MBOUKEM KEPGUIE VANIEL (IR)**
* **NGWA KEM JEREMY ABAPTISTE DARREN (IR)**

## Prérequis
* **JDK** (Java Development Kit, version 17 ou 21 recommandée) installé et accessible dans le terminal (`java -version` et `javac -version`).
* Un navigateur web moderne (Edge, Chrome, Firefox, etc.).

## Structure du projet
* `ServeurLina.java` : serveur HTTP local (port `9090`), interface web et gestion des routes (`/auth`, `/messages`, `/envoyer-message`, `/upload`, `/fichiers`, `/telecharger`, `/en-ligne`, `/deconnexion`).
* `lina_data/` : dossier créé automatiquement au démarrage contenant :
  * `utilisateurs.txt` : comptes enregistrés (mot de passe haché en **SHA-256**).
  * `messages.txt` : historique persistant des messages.
  * `uploads/` : fichiers partagés sur le réseau local.
* `README.md` : documentation du projet.

## Compilation et lancement
Dans un terminal ouvert dans le dossier du projet (`LINA`) :

```powershell
javac -encoding UTF-8 ServeurLina.java
java ServeurLina
```

Une fois le serveur démarré :
* **Sur la machine hôte :** ouvrir `http://localhost:9090`
* **Sur un autre appareil du même réseau local :** trouver l'adresse IPv4 locale via `ipconfig` (ex. `172.20.10.2`), puis ouvrir `http://<IP_LOCALE>:9090` (en autorisant le port TCP `9090` dans le pare-feu si nécessaire).

## Compte de test par défaut
* **Identifiant :** `marie`
* **Mot de passe :** `1234`