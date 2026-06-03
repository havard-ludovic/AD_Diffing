import json
import os
import sys
import argparse
import uuid # Pour gérer les GUID binaires de Microsoft
from datetime import datetime
from ldap3 import Server, Connection, ALL, SUBTREE, LEVEL, BASE
from colorama import init, Fore, Style

UAC_FLAGS = {
    1: "SCRIPT",
    2: "ACCOUNTDISABLE",
    8: "HOMEDIR_REQUIRED",
    16: "LOCKOUT",
    32: "PASSWD_NOTREQD",
    64: "PASSWD_CANT_CHANGE",
    128: "ENCRYPTED_TEXT_PWD_ALLOWED",
    256: "TEMP_DUPLICATE_ACCOUNT",
    512: "NORMAL_ACCOUNT",
    2048: "INTERDOMAIN_TRUST_ACCOUNT",
    4096: "WORKSTATION_TRUST_ACCOUNT",
    8192: "SERVER_TRUST_ACCOUNT",
    65536: "DONT_EXPIRE_PASSWORD",
    131072: "MNS_LOGON_ACCOUNT",
    262144: "SMARTCARD_REQUIRED",
    524288: "TRUSTED_FOR_DELEGATION",
    1048576: "NOT_DELEGATED",
    2097152: "USE_DES_KEY_ONLY",
    4194304: "DONT_REQ_PREAUTH",
    8388608: "PASSWORD_EXPIRED",
    16777216: "TRUSTED_TO_AUTH_FOR_DELEGATION",
    67108864: "PARTIAL_SECRETS_ACCOUNT"
}

class ADDiffTool:
    def __init__(self, server_url, user, password, base_dn, mapping=None, admin_groups=None, server_type='ad'):
        init(autoreset=True)
        self.server_url = server_url
        self.user = user
        self.password = password
        self.base_dn = base_dn
        
        # Mapping par défaut (AD Standard) si non fourni
        self.mapping = mapping or {
            "guid": "objectGUID",
            "sAMAccountName": "sAMAccountName",
            "uac": "userAccountControl",
            "pwdLastSet": "pwdLastSet",
            "spn": "servicePrincipalName",
            "memberOf": "memberOf"
        }
        
        # Liste des DN de groupes sensibles (ex: Domain Admins, Enterprise Admins)
        self.admin_groups = admin_groups or []
        self.server_type = server_type.lower() # 'ad' ou 'openldap'
        
        self.snapshot_dir = "snapshots"
        if not os.path.exists(self.snapshot_dir):
            os.makedirs(self.snapshot_dir)

    def capture_snapshot(self):
        print(f"[*] Connexion à {self.server_url}...")
        server = Server(self.server_url, get_info=ALL)
        
        try:
            with Connection(server, user=self.user, password=self.password, auto_bind=True) as conn:
				# Identification des "Shadow Admins" (Spécifique AD microsoft)
                # On crée un set des GUIDs qui ont des droits admin récursifs
                print("[*] Analyse récursive des privilèges (Shadow Admins)...")
                all_admin_guids = self.get_admin_guids(conn)
                
                # Récupération de tous les attributs du mapping + les attributs opérationnels (+)
                # On demande explicitement les clés du mapping pour être sûr qu'AD et OpenLDAP les renvoient
                attrs_to_fetch = list(self.mapping.values()) + ['*', '+']
                
                conn.search(self.base_dn, '(objectClass=*)', SUBTREE, attributes=attrs_to_fetch)
                
                snapshot = {}
                
                
                for entry in conn.entries:
                    # Extraction du GUID
                    guid_value = getattr(entry, self.mapping["guid"]).value
                    
                    # Normalisation du GUID : AD renvoie du binaire, OpenLDAP du texte
                    obj_guid = str(uuid.UUID(bytes_le=guid_value)) if isinstance(guid_value, bytes) else str(guid_value)
    
                    # 2. Construction de l'objet
                    obj_data = {"dn": entry.entry_dn} 
                    
                    for ad_key, real_key in self.mapping.items():
                        if ad_key == "guid": continue
                        
                        if hasattr(entry, real_key):
                            val = getattr(entry, real_key).value
                            if isinstance(val, list):
                                obj_data[ad_key] = sorted([str(i) for i in val])
                            else:
                                obj_data[ad_key] = str(val) if val is not None else ""
                        else:
                            obj_data[ad_key] = [] if ad_key in ["memberOf", "spn"] else ""
                            
                    # Pour savoir si l'objet à des droits admin
                    obj_data["is_admin"] = "TRUE" if obj_guid in all_admin_guids else "FALSE"
                    
                    snapshot[obj_guid] = obj_data
                
                return snapshot
                
        except Exception as e:
            print(f"{Fore.RED}[!] Erreur LDAP : {e}")
            return None

    def save_snapshot(self, data):
        """Sauvegarde le dictionnaire dans un fichier JSON avec timestamp."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"snapshot_{timestamp}.json"
        filepath = os.path.join(self.snapshot_dir, filename)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=4, ensure_ascii=False)
        
        print(f"{Fore.CYAN}[+] Snapshot sauvegardé : {filepath}")
        return filepath

    def load_snapshot(self, filepath):
        """Charge un fichier JSON."""
        with open(filepath, 'r', encoding='utf-8') as f:
            return json.load(f)

    def compare(self, old_snap, new_snap):
        diff = {"added": [], "removed": [], "modified": [], "moved": []}
        old_guids = set(old_snap.keys())
        new_guids = set(new_snap.keys())
    
        # Ajouts / Suppressions basés sur le GUID
        for guid in (new_guids - old_guids):
            diff["added"].append(new_snap[guid])
        
        for guid in (old_guids - new_guids):
            diff["removed"].append(old_snap[guid])
    
        # Analyse des objets persistants
        for guid in (old_guids & new_guids):
            changes = {}
            
            # Cas spécifique du DN (Déplacement)
            if old_snap[guid]["dn"] != new_snap[guid]["dn"]:
                diff["moved"].append({ "guid": guid, "old_dn": old_snap[guid]["dn"], "new_dn": new_snap[guid]["dn"]})
    
            # On inclut 'is_admin' dans la comparaison des attributs
            keys_to_check = list(self.mapping.keys()) + ["is_admin"]
            
            # Autres modifications
            for key in keys_to_check:
                if key in ["guid", "dn"]: continue
                if old_snap[guid][key] != new_snap[guid][key]:
                    changes[key] = {"old": old_snap[guid][key], "new": new_snap[guid][key]}
            
            if changes:
                diff["modified"].append({"guid": guid, "dn": new_snap[guid]["dn"], "changes": changes})
                
        return diff

    def resolve_uac(self, uac_value):
        """Décode le bitmask UAC en une liste de flags lisibles."""
        if not uac_value or not str(uac_value).isdigit():
            return "N/A"
            
        val = int(uac_value)
        flags = [desc for bit, desc in UAC_FLAGS.items() if val & bit]
        return " | ".join(flags) if flags else f"UNKNOWN ({val})"
        
    def get_admin_guids(self, conn):
        """Identifie tous les objets ayant des droits admin, même imbriqués."""
        admin_guids = set()
        guid_attr = self.mapping["guid"]
        member_attr = self.mapping.get("memberOf", "member")
        
        # On demande l'UUID + les attributs de membres + les attributs opérationnels (+)
        search_attrs = [guid_attr, 'objectClass', member_attr, 'uniqueMember', '+']

        if self.server_type == 'ad':
            for group_dn in self.admin_groups:
                search_filter = f"(memberOf:1.2.840.113556.1.4.1941:={group_dn})"
                conn.search(self.base_dn, search_filter, SUBTREE, attributes=[guid_attr])
                for entry in conn.entries:
                    g_val = getattr(entry, guid_attr).value
                    admin_guids.add(str(uuid.UUID(bytes_le=g_val)) if isinstance(g_val, bytes) else str(g_val))
        else:
            # --- LOGIQUE OPENLDAP ---
            groups_to_crawl = list(self.admin_groups)
            visited_dns = set()

            while groups_to_crawl:
                current_dn = groups_to_crawl.pop(0)
                if current_dn in visited_dns: continue
                visited_dns.add(current_dn)

                # Recherche scope BASE pour l'objet actuel
                conn.search(current_dn, '(objectClass=*)', BASE, attributes=search_attrs)
                if not conn.entries:
                    continue
                
                entry = conn.entries[0]
                
                # 1. Récupération sécurisée du GUID
                if guid_attr in entry:
                    val = entry[guid_attr].value
                    if val:
                        admin_guids.add(str(val))

                # 2. Récupération sécurisée des membres (Le fix est ici : "or []")
                # On teste 'member' (via mapping) ET 'uniqueMember' (OpenLDAP standard)
                potential_members = []
                
                if member_attr in entry:
                    m_val = entry[member_attr].value
                    if m_val:
                        potential_members.extend(m_val if isinstance(m_val, list) else [m_val])
                
                if 'uniqueMember' in entry:
                    u_val = entry['uniqueMember'].value
                    if u_val:
                        potential_members.extend(u_val if isinstance(u_val, list) else [u_val])

                # 3. Ajout à la file de crawl
                for m in potential_members:
                    if m and m not in visited_dns:
                        groups_to_crawl.append(m)
                                
        print(f"{Fore.GREEN}[+] Analyse terminée. Total admin trouvés : {len(admin_guids)}")
        return admin_guids

    def run_report(self, diff):
        """Affiche un rapport clair et coloré."""
        print(f"\n{Style.BRIGHT}{'='*25} RAPPORT DE DIFF AD {'='*25}")

        if not any(diff.values()):
            print(f"{Fore.CYAN}Aucun changement détecté.")
            return

        for dn in diff["added"]:
            print(f"{Fore.GREEN}{Style.BRIGHT}[+] NOUVEL OBJET : {dn}")

        for dn in diff["removed"]:
            print(f"{Fore.RED}{Style.BRIGHT}[-] OBJET SUPPRIMÉ : {dn}")

        # Affichage des déplacements (Moves)
        if diff["moved"]:
            print(f"\n{Fore.CYAN}{Style.BRIGHT}[->] OBJETS DÉPLACÉS OU RENOMMÉS :")
            for item in diff["moved"]:
                print(f"    GUID: {item['guid']}")
                print(f"    De : {Fore.WHITE}{Style.BRIGHT}{item['old_dn']}")
                print(f"    À  : {Fore.GREEN}{Style.BRIGHT}{item['new_dn']}")

        # 3. Modifications
        for item in diff["modified"]:
            print(f"\n{Fore.YELLOW}{Style.BRIGHT}[!] MODIFIÉ : {item['dn']}  (GUID: {item['guid']})")
            
            for attr, val in item["changes"].items():
                # On définit si le changement est sensible (Security Risk)
                is_critical = attr in ["memberOf", "uac", "spn"]
                
                old_display = val['old']
                new_display = val['new']
                
                if attr == "is_admin":
                    if val['old'] == "FALSE" and val['new'] == "TRUE":
                        print(f"    {Fore.RED}{Style.BRIGHT}!!! ALERTE PRIVILEGE ESCALATION !!! L'utilisateur a maintenant des droits Admin (is_admin: FALSE -> TRUE)")
                    if val['old'] == "TRUE" and val['new'] == "FALSE":
                        print(f"    {Fore.GREEN}[i] L'utilisateur a perdu ses droits Admin récursifs (is_admin: TRUE -> FALSE (Privilèges retirés))")
                    continue
                
                if is_critical:
                    # Rouge Gras pour le critique
                    color_attr = Fore.RED + Style.BRIGHT
                    label = "!! CRITIQUE !!"

                    if attr == "uac":
                        old_display = f"{val['old']} ({self.resolve_uac(val['old'])})"
                        new_display = f"{val['new']} ({self.resolve_uac(val['new'])})"
                    
                else:
                    # Blanc simple pour le reste
                    color_attr = Fore.WHITE
                    label = "  "

                print(f"    {color_attr}{label} {attr}: {old_display} -> {Fore.GREEN}{new_display}")
        
        print(f"\n{Style.BRIGHT}{'='*70}\n")


if __name__ == "__main__":
    
    admins = ["cn=Domain Admins,ou=Groups,dc=lab,dc=local","cn=Admin_Svc,ou=Admins,dc=lab,dc=local","cn=Administrators,cn=Builtin,dc=pirate,dc=htb","CN=Domain Admins,CN=Users,DC=pirate,DC=htb","CN=Enterprise Admins,CN=Users,DC=pirate,DC=htb","CN=Schema Admins,CN=Users,DC=pirate,DC=htb"]
    
    parser = argparse.ArgumentParser(description="Outil de Diffing AD/OpenLDAP - Détection de Shadow Admins")

    # 1. Paramètre pour le type de serveur
    parser.add_argument("--type", choices=["ad", "openldap"], required=True, 
                        help="Type de serveur : 'ad' pour Microsoft AD ou 'openldap' pour OpenLDAP")

    # Mode 1 : Première capture
    parser.add_argument("--snapshot", action="store_true",
                        help="Effectue une capture initiale et l'enregistre dans un fichier JSON")

    # Mode 2 : Live vs Ancien
    parser.add_argument("--compare-live", metavar="OLD_JSON",
                        help="Compare l'état actuel du serveur avec une ancienne capture JSON")

    # Mode 3 : Ancien vs Ancien (nécessite 2 arguments)
    parser.add_argument("--diff", nargs=2, metavar=("FILE1", "FILE2"),
                        help="Compare deux fichiers de capture JSON existants")

    args = parser.parse_args()

    try:
        # Initialisation de l'outil avec le type spécifié
        # Note : Assure-toi que tes paramètres de connexion (host, user, etc.) sont bien définis
        if(args.type == "ad"):
            # Configuration pour Microsoft AD (box htb pirate)
            MY_MAPPING = {
                "guid": "objectGUID",
                "sAMAccountName": "sAMAccountName",
                "uac": "userAccountControl",
                "pwdLastSet": "pwdLastSet",
                "spn": "servicePrincipalName",
                "memberOf": "memberOf"
            }
    		
            tool = ADDiffTool(
                server_url="ldap://10.129.59.63:389", 
                user="cn=pentest,cn=users,dc=pirate,dc=htb", 
                password="p3nt3st2025!&", 
                base_dn="dc=pirate,dc=htb",
                mapping=MY_MAPPING,
                admin_groups=admins,
                server_type=args.type
            )
            
        else:
            # Configuration pour OpenLDAP
            MY_MAPPING = {
                "guid": "entryUUID",
                "sAMAccountName": "uid",
                "uac": "uidNumber",
                "pwdLastSet": "description",
                "spn": "employeeType",
                "memberOf": "member"
	         }
    		
            tool = ADDiffTool(
                server_url="ldap://localhost:389", 
                user="cn=admin,dc=lab,dc=local", 
                password="admin", 
                base_dn="dc=lab,dc=local",
                mapping=MY_MAPPING,
                admin_groups=admins,
                server_type=args.type
            )

        # LOGIQUE DES MODES
        
        # MODE : DIFF ENTRE DEUX FICHIERS
        if args.diff:
            print(f"[*] Comparaison de {args.diff[0]} et {args.diff[1]}...")
            old_state = tool.load_snapshot(f"{args.diff[0]}")
            new_state = tool.load_snapshot(f"{args.diff[1]}")
            diff_result = tool.compare(old_state, new_state)
            tool.run_report(diff_result)

        # MODE : CAPTURE SEULE
        elif args.snapshot:
            print(f"[*] Lancement d'une capture unique vers le dossier snapshot...")
            current_state = tool.capture_snapshot()
            tool.save_snapshot(current_state)
            print(f"[+] Capture terminée et sauvegardée.")

        # MODE : LIVE VS ANCIEN
        elif args.compare_live:
            print(f"[*] Comparaison du serveur Live avec {args.compare_live}...")
            old_state = tool.load_snapshot(args.compare_live)
            current_state = tool.capture_snapshot()
            tool.save_snapshot(current_state)
            diff_result = tool.compare(old_state, current_state)
            tool.run_report(diff_result)
        
        else:
            parser.print_help()

    except Exception as e:
        print(f"{Fore.RED}[!] Une erreur est survenue : {e}")
        sys.exit(1)

