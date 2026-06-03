# AD_Diffing

Un outil d'audit de sécurité écrit en Python permettant de réaliser des captures d'état (*snapshots*) d'un annuaire Active Directory (Microsoft) ou OpenLDAP, afin d'identifier les modifications de structure, d'attributs sensibles et de détecter les élévations de privilèges cachées (*Shadow Admins*).

---

## 🚀 Fonctionnalités

* **Multi-Annuaire :** Support natif de Microsoft Active Directory et OpenLDAP grâce à un système de mapping d'attributs dynamique.
* **Analyse Récursive (Shadow Admins) :** Calcul en temps réel des privilèges administratifs récursifs (groupes imbriqués).
* **Détection d'Élévation de Privilèges :** Alertes visuelles critiques si un utilisateur standard obtient des droits d'administrateur.
* **Décodage UAC :** Traduction automatique du bitmask *User Account Control* (AD) en drapeaux lisibles (ex: `ACCOUNTDISABLE`, `DONT_EXPIRE_PASSWORD`).
* **Diffing Avancé :** Détection des objets ajoutés, supprimés, modifiés, déplacés ou renommés (via suivi par GUID/UUID).

---

## 📦 Structure du Projet

```text
📁 .
├── AD_Diffing.py           # Script principal de l'outil
├── 📁 snapshots/            # Dossier de stockage automatique des fichiers JSON
├── 📁 image/                # Dossier contenant les captures d'écran de l'outil
│   └── diff_example.png     # Image montrant la différence entre 2 snapshots
└── 📁 openldap_test_lab/    # Fichiers de configuration du laboratoire OpenLDAP de test
```

---

## 🛠️ Installation et Prérequis
Installez les dépendances Python nécessaires depuis votre terminal (par exemple sur Kali Linux) :

```Bash
pip install ldap3 colorama
```

Assurez-vous d'avoir les accès réseau vers vos serveurs cibles (Lab local ou infrastructure de test Hack The Box).

---

## 💻 Utilisation
L'outil s'exécute en ligne de commande et requiert obligatoirement le paramètre --type (ad ou openldap).
<br>

#### 1. Mode Snapshot (Première capture)
Prend une photo de l'état actuel de l'annuaire et génère automatiquement un fichier JSON horodaté dans le dossier snapshots/.

```Bash
python AD_Diffing.py --type openldap --snapshot
```
<br>

#### 2. Mode Compare-Live (Serveur en direct VS Ancienne capture)
Compare l'état actuel de votre serveur avec une capture précédente, génère un rapport de différences, puis sauvegarde le nouvel état actuel.

```Bash
python AD_Diffing.py --type openldap --compare-live snapshots/snapshot_initial.json
```

<br>

#### 3. Mode Diff (Ancienne capture VS Ancienne capture)
Compare deux captures existants de manière totalement hors-ligne, sans interroger le serveur LDAP.

```Bash
python AD_Diffing.py --type openldap --diff snapshots/v1.json snapshots/v2.json
```

<br>

## 📊 Aperçu du Rapport de Différence
Voici un exemple visuel du rapport généré par l'outil lors de la comparaison de deux captures, mettant en évidence les modifications critiques d'attributs et les alertes d'élévation de privilèges :

![image](./image/image.png)

<br>

## 🧪 Laboratoire de Test (OpenLDAP)
Le dossier openldap_test_lab/ contient tous les fichiers .ldif nécessaires pour monter votre propre environnement de test et simuler des attaques ou des modifications de droits :

<br>

#### 1. Activer memberof et refint  : 
Configurer deux extensions avec les fichiers enable_memberof.ldif et enable_refint.ldif pour résoudre un problème fondamental de direction : par défaut, un groupe sait qui sont ses membres (via l'attribut member), mais un utilisateur ne "sait" pas à quels groupes il appartient.

```Bash
sudo ldapadd -Q -Y EXTERNAL -H ldapi:/// -f openldap_test_lab/enable_memberof.ldif
sudo ldapadd -Q -Y EXTERNAL -H ldapi:/// -f openldap_test_lab/enable_refint.ldif
```

<br>

#### 2. Initialisation (V1) : 
Injectez le fichier v1.ldif pour créer l'arborescence de base (OU Users, OU Admins, l'utilisateur Alice et le groupe de service).

```Bash
ldapadd -x -D "cn=admin,dc=lab,dc=local" -W -f openldap_test_lab/v1.ldif
```

<br>

#### 3. Simulation d'Attaque / Persistance (V2) : 
Appliquez le fichier v2.ldif pour simuler la création d'un groupe Shadow Admin imbriqué ajoutant secrètement des privilèges administratifs à un utilisateur standard.

```Bash
ldapmodify -x -D "cn=admin,dc=lab,dc=local" -W -f openldap_test_lab/v2.ldif
```

<br>

#### 4. Commande de remise à zéro
```Bash
sudo systemctl stop slapd
sudo rm -rf /var/lib/ldap/*
sudo slapadd -F /etc/ldap/slapd.d -n 0 -l /dev/null # Recrée une base vide
sudo systemctl start slapd
```

<br>

## 🔒 Configuration Cible (Hardcoded)
La configuration des serveurs, identifiants de connexion et groupes d'administration surveillés est centralisée dans le bloc main du script AD_Diffing.py. Vous pouvez y modifier :

* L'adresse IP de votre cible Active Directory (ex: Box HTB Pirate 10.129.59.63).

* Vos configurations OpenLDAP locales (localhost).

* les groupes considérés comme administrateur
