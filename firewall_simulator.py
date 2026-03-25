import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import time
import random
from datetime import datetime

class BasicFirewall:
    def __init__(self):
        self.zones = {
            "LAN": {"interfaces": ["eth0"], "description": "Réseau local de confiance"},
            "WAN": {"interfaces": ["eth1"], "description": "Internet (non fiable)"},
            "DMZ": {"interfaces": ["eth2"], "description": "Zone démilitarisée pour serveurs publics"}
        }
        
        self.rules = []
        self.nat_enabled = False
        self.logging_enabled = False
        self.log_entries = []
        self.is_running = False
        self.traffic_thread = None
        
        # Ajouter quelques règles par défaut
        self.add_default_rules()
    
    def add_default_rules(self):
        # Règles par défaut
        default_rules = [
            {"id": 1, "action": "ACCEPT", "source": "LAN", "destination": "any", "protocol": "any", 
             "description": "Autoriser tout trafic du LAN vers n'importe où"},
            {"id": 2, "action": "DROP", "source": "any", "destination": "LAN", "protocol": "any", 
             "description": "Refuser tout trafic entrant vers le LAN par défaut"},
            {"id": 3, "action": "ACCEPT", "source": "WAN", "destination": "DMZ", "protocol": "tcp", 
             "port": "80,443", "description": "Autoriser HTTP/HTTPS vers la DMZ"},
            {"id": 4, "action": "DROP", "source": "any", "destination": "any", "protocol": "any", 
             "description": "Refuser tout autre trafic"}
        ]
        
        for rule in default_rules:
            self.rules.append(rule)
    
    def add_rule(self, action, source, destination, protocol, port="any", description=""):
        rule_id = max([r["id"] for r in self.rules], default=0) + 1
        new_rule = {
            "id": rule_id,
            "action": action,
            "source": source,
            "destination": destination,
            "protocol": protocol,
            "port": port,
            "description": description
        }
        self.rules.append(new_rule)
        self.log_event("RULE_ADD", f"Règle ajoutée: {action} {protocol} de {source} vers {destination}")
        return rule_id
    
    def delete_rule(self, rule_id):
        for i, rule in enumerate(self.rules):
            if rule["id"] == rule_id:
                removed_rule = self.rules.pop(i)
                self.log_event("RULE_DELETE", f"Règle supprimée: {removed_rule['action']} {removed_rule['protocol']} de {removed_rule['source']} vers {removed_rule['destination']}")
                return True
        return False
    
    def enable_nat(self, enable=True):
        self.nat_enabled = enable
        status = "activé" if enable else "désactivé"
        self.log_event("NAT_CHANGE", f"NAT {status}")
    
    def enable_logging(self, enable=True):
        self.logging_enabled = enable
        status = "activé" if enable else "désactivé"
        self.log_event("LOGGING_CHANGE", f"Journalisation {status}")
    
    def log_event(self, event_type, message):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = f"{timestamp} [{event_type}] {message}"
        self.log_entries.append(log_entry)
        
        # Garder seulement les 100 dernières entrées
        if len(self.log_entries) > 100:
            self.log_entries.pop(0)
    
    def simulate_traffic(self):
        """Simule le trafic réseau pour tester le pare-feu"""
        sources = ["192.168.1.10", "192.168.1.15", "10.0.0.5", "8.8.8.8", "142.251.32.14"]
        destinations = ["192.168.1.1", "10.0.0.10", "8.8.8.8", "142.251.32.14", "192.168.1.100"]
        protocols = ["TCP", "UDP", "ICMP"]
        services = ["HTTP", "HTTPS", "SSH", "DNS", "FTP"]
        
        while self.is_running:
            time.sleep(random.uniform(0.5, 2.0))
            
            source = random.choice(sources)
            dest = random.choice(destinations)
            protocol = random.choice(protocols)
            service = random.choice(services)
            port = random.randint(1, 65535)
            
            # Déterminer la zone source et destination
            src_zone = "LAN" if source.startswith(("192.168.1", "10.0.0")) else "WAN"
            dst_zone = "LAN" if dest.startswith(("192.168.1", "10.0.0")) else "WAN"
            
            # Vérifier les règles
            action = self.check_rules(src_zone, dst_zone, protocol, port)
            
            # Journaliser si activé
            if self.logging_enabled:
                log_msg = f"{action} {protocol} {service} de {source}({src_zone}) vers {dest}({dst_zone}):{port}"
                self.log_event("TRAFFIC", log_msg)
    
    def check_rules(self, src_zone, dst_zone, protocol, port):
        """Vérifie le trafic par rapport aux règles configurées"""
        for rule in self.rules:
            # Vérifier si la règle correspond
            if ((rule["source"] == "any" or rule["source"] == src_zone) and
                (rule["destination"] == "any" or rule["destination"] == dst_zone) and
                (rule["protocol"] == "any" or rule["protocol"] == protocol)):
                
                return rule["action"]
        
        # Action par défaut si aucune règle ne correspond
        return "DROP"
    
    def start_firewall(self):
        if not self.is_running:
            self.is_running = True
            self.traffic_thread = threading.Thread(target=self.simulate_traffic)
            self.traffic_thread.daemon = True
            self.traffic_thread.start()
            self.log_event("FIREWALL", "Pare-feu démarré")
    
    def stop_firewall(self):
        self.is_running = False
        if self.traffic_thread:
            self.traffic_thread.join(timeout=1.0)
        self.log_event("FIREWALL", "Pare-feu arrêté")

class FirewallApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Configuration de Pare-feu Basique")
        self.root.geometry("900x700")
        self.root.resizable(True, True)
        
        self.firewall = BasicFirewall()
        
        self.create_widgets()
        self.update_rules_list()
        self.update_log_display()
        
        # Démarrer le pare-feu
        self.firewall.start_firewall()
    
    def create_widgets(self):
        # Notebook (onglets)
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Onglet Règles
        self.rules_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.rules_frame, text="Règles du Pare-feu")
        
        # Onglet Zones
        self.zones_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.zones_frame, text="Zones Réseau")
        
        # Onglet Journal
        self.log_frame = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.log_frame, text="Journal des Événements")
        
        # Configuration de l'onglet Règles
        self.setup_rules_tab()
        
        # Configuration de l'onglet Zones
        self.setup_zones_tab()
        
        # Configuration de l'onglet Journal
        self.setup_log_tab()
        
        # Barre de statut
        self.status_var = tk.StringVar()
        self.status_var.set("Pare-feu actif | NAT: Désactivé | Journalisation: Désactivée")
        status_bar = ttk.Label(self.root, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W)
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)
    
    def setup_rules_tab(self):
        # Frame pour les contrôles
        controls_frame = ttk.Frame(self.rules_frame)
        controls_frame.pack(fill=tk.X, pady=(0, 10))
        
        # Boutons d'action
        ttk.Button(controls_frame, text="Ajouter une Règle", command=self.show_add_rule_dialog).pack(side=tk.LEFT, padx=(0, 10))
        ttk.Button(controls_frame, text="Supprimer la Règle", command=self.delete_selected_rule).pack(side=tk.LEFT, padx=(0, 10))
        
        # NAT et Journalisation
        ttk.Checkbutton(controls_frame, text="Activer NAT", 
                       command=lambda: self.toggle_nat()).pack(side=tk.RIGHT, padx=(10, 0))
        ttk.Checkbutton(controls_frame, text="Activer la Journalisation", 
                       command=lambda: self.toggle_logging()).pack(side=tk.RIGHT)
        
        # Treeview pour les règles
        columns = ("id", "action", "source", "destination", "protocol", "port", "description")
        self.rules_tree = ttk.Treeview(self.rules_frame, columns=columns, show="headings", height=15)
        
        # Définir les en-têtes
        self.rules_tree.heading("id", text="ID")
        self.rules_tree.heading("action", text="Action")
        self.rules_tree.heading("source", text="Source")
        self.rules_tree.heading("destination", text="Destination")
        self.rules_tree.heading("protocol", text="Protocole")
        self.rules_tree.heading("port", text="Port")
        self.rules_tree.heading("description", text="Description")
        
        # Définir les largeurs de colonnes
        self.rules_tree.column("id", width=40)
        self.rules_tree.column("action", width=60)
        self.rules_tree.column("source", width=80)
        self.rules_tree.column("destination", width=80)
        self.rules_tree.column("protocol", width=80)
        self.rules_tree.column("port", width=80)
        self.rules_tree.column("description", width=200)
        
        # Barre de défilement
        scrollbar = ttk.Scrollbar(self.rules_frame, orient=tk.VERTICAL, command=self.rules_tree.yview)
        self.rules_tree.configure(yscrollcommand=scrollbar.set)
        
        self.rules_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
    
    def setup_zones_tab(self):
        # Treeview pour les zones
        columns = ("name", "interfaces", "description")
        self.zones_tree = ttk.Treeview(self.zones_frame, columns=columns, show="headings", height=10)
        
        # Définir les en-têtes
        self.zones_tree.heading("name", text="Nom de Zone")
        self.zones_tree.heading("interfaces", text="Interfaces")
        self.zones_tree.heading("description", text="Description")
        
        # Remplir avec les données des zones
        for zone_name, zone_info in self.firewall.zones.items():
            interfaces = ", ".join(zone_info["interfaces"])
            self.zones_tree.insert("", tk.END, values=(zone_name, interfaces, zone_info["description"]))
        
        self.zones_tree.pack(fill=tk.BOTH, expand=True)
        
        # Informations sur les zones
        info_text = """
        Zones réseau définies:
        - LAN (Local Area Network): Réseau local de confiance
        - WAN (Wide Area Network): Internet (non fiable)
        - DMZ (Demilitarized Zone): Zone intermédiaire pour serveurs publics
        
        Stratégie recommandée:
        1. Autoriser le trafic sortant du LAN
        2. Restreindre sévèrement le trafic entrant vers le LAN
        3. Contrôler strictement l'accès à la DMZ
        """
        
        info_label = ttk.Label(self.zones_frame, text=info_text, justify=tk.LEFT)
        info_label.pack(fill=tk.X, pady=(10, 0))
    
    def setup_log_tab(self):
        # Zone de texte pour le journal
        self.log_text = scrolledtext.ScrolledText(self.log_frame, width=80, height=20)
        self.log_text.pack(fill=tk.BOTH, expand=True)
        self.log_text.config(state=tk.DISABLED)
        
        # Contrôles du journal
        controls_frame = ttk.Frame(self.log_frame)
        controls_frame.pack(fill=tk.X, pady=(10, 0))
        
        ttk.Button(controls_frame, text="Actualiser", command=self.update_log_display).pack(side=tk.LEFT)
        ttk.Button(controls_frame, text="Effacer le Journal", command=self.clear_log).pack(side=tk.LEFT, padx=(10, 0))
        ttk.Button(controls_frame, text="Exporter vers un fichier", command=self.export_log).pack(side=tk.RIGHT)
    
    def update_rules_list(self):
        # Effacer les entrées existantes
        for item in self.rules_tree.get_children():
            self.rules_tree.delete(item)
        
        # Ajouter les règles actuelles
        for rule in self.firewall.rules:
            self.rules_tree.insert("", tk.END, values=(
                rule["id"], rule["action"], rule["source"], rule["destination"], 
                rule["protocol"], rule.get("port", "any"), rule["description"]
            ))
    
    def update_log_display(self):
        self.log_text.config(state=tk.NORMAL)
        self.log_text.delete(1.0, tk.END)
        
        for entry in self.firewall.log_entries:
            self.log_text.insert(tk.END, entry + "\n")
        
        self.log_text.config(state=tk.DISABLED)
        self.log_text.see(tk.END)  # Faire défiler vers le bas
        
        # Mettre à jour le statut
        nat_status = "Activé" if self.firewall.nat_enabled else "Désactivé"
        log_status = "Activée" if self.firewall.logging_enabled else "Désactivée"
        self.status_var.set(f"Pare-feu actif | NAT: {nat_status} | Journalisation: {log_status}")
    
    def show_add_rule_dialog(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("Ajouter une Règle de Pare-feu")
        dialog.geometry("500x400")
        dialog.transient(self.root)
        dialog.grab_set()
        
        # Variables pour les champs
        action_var = tk.StringVar(value="ACCEPT")
        source_var = tk.StringVar(value="any")
        dest_var = tk.StringVar(value="any")
        protocol_var = tk.StringVar(value="any")
        port_var = tk.StringVar(value="any")
        desc_var = tk.StringVar()
        
        # Frame pour les champs
        fields_frame = ttk.Frame(dialog, padding="10")
        fields_frame.pack(fill=tk.BOTH, expand=True)
        
        # Action
        ttk.Label(fields_frame, text="Action:").grid(row=0, column=0, sticky=tk.W, pady=(0, 5))
        action_combo = ttk.Combobox(fields_frame, textvariable=action_var, values=["ACCEPT", "DROP", "REJECT"], state="readonly")
        action_combo.grid(row=0, column=1, sticky=tk.EW, pady=(0, 5), padx=(5, 0))
        
        # Source
        ttk.Label(fields_frame, text="Source:").grid(row=1, column=0, sticky=tk.W, pady=(0, 5))
        source_combo = ttk.Combobox(fields_frame, textvariable=source_var, 
                                   values=["any", "LAN", "WAN", "DMZ"], state="readonly")
        source_combo.grid(row=1, column=1, sticky=tk.EW, pady=(0, 5), padx=(5, 0))
        
        # Destination
        ttk.Label(fields_frame, text="Destination:").grid(row=2, column=0, sticky=tk.W, pady=(0, 5))
        dest_combo = ttk.Combobox(fields_frame, textvariable=dest_var, 
                                 values=["any", "LAN", "WAN", "DMZ"], state="readonly")
        dest_combo.grid(row=2, column=1, sticky=tk.EW, pady=(0, 5), padx=(5, 0))
        
        # Protocole
        ttk.Label(fields_frame, text="Protocole:").grid(row=3, column=0, sticky=tk.W, pady=(0, 5))
        protocol_combo = ttk.Combobox(fields_frame, textvariable=protocol_var, 
                                     values=["any", "tcp", "udp", "icmp"], state="readonly")
        protocol_combo.grid(row=3, column=1, sticky=tk.EW, pady=(0, 5), padx=(5, 0))
        
        # Port
        ttk.Label(fields_frame, text="Port:").grid(row=4, column=0, sticky=tk.W, pady=(0, 5))
        ttk.Entry(fields_frame, textvariable=port_var).grid(row=4, column=1, sticky=tk.EW, pady=(0, 5), padx=(5, 0))
        
        # Description
        ttk.Label(fields_frame, text="Description:").grid(row=5, column=0, sticky=tk.W, pady=(0, 5))
        ttk.Entry(fields_frame, textvariable=desc_var).grid(row=5, column=1, sticky=tk.EW, pady=(0, 5), padx=(5, 0))
        
        # Boutons
        button_frame = ttk.Frame(dialog, padding="10")
        button_frame.pack(fill=tk.X)
        
        ttk.Button(button_frame, text="Annuler", command=dialog.destroy).pack(side=tk.RIGHT, padx=(5, 0))
        ttk.Button(button_frame, text="Ajouter", 
                  command=lambda: self.add_rule_and_close(
                      action_var.get(), source_var.get(), dest_var.get(), 
                      protocol_var.get(), port_var.get(), desc_var.get(), dialog)
                  ).pack(side=tk.RIGHT)
        
        # Configuration de la grille
        fields_frame.columnconfigure(1, weight=1)
        dialog.columnconfigure(0, weight=1)
    
    def add_rule_and_close(self, action, source, destination, protocol, port, description, dialog):
        self.firewall.add_rule(action, source, destination, protocol, port, description)
        self.update_rules_list()
        dialog.destroy()
    
    def delete_selected_rule(self):
        selected = self.rules_tree.selection()
        if not selected:
            messagebox.showwarning("Aucune sélection", "Veuillez sélectionner une règle à supprimer")
            return
        
        rule_id = int(self.rules_tree.item(selected[0], "values")[0])
        if messagebox.askyesno("Confirmer", "Êtes-vous sûr de vouloir supprimer cette règle?"):
            if self.firewall.delete_rule(rule_id):
                self.update_rules_list()
                self.update_log_display()
    
    def toggle_nat(self):
        self.firewall.enable_nat(not self.firewall.nat_enabled)
        self.update_log_display()
    
    def toggle_logging(self):
        self.firewall.enable_logging(not self.firewall.logging_enabled)
        self.update_log_display()
    
    def clear_log(self):
        if messagebox.askyesno("Confirmer", "Êtes-vous sûr de vouloir effacer le journal?"):
            self.firewall.log_entries.clear()
            self.update_log_display()
    
    def export_log(self):
        # En situation réelle, on enregistrerait dans un fichier
        messagebox.showinfo("Exporter", "Fonctionnalité d'exportation à implémenter")
    
    def on_closing(self):
        self.firewall.stop_firewall()
        self.root.destroy()

def main():
    root = tk.Tk()
    app = FirewallApp(root)
    root.protocol("WM_DELETE_WINDOW", app.on_closing)
    root.mainloop()

if __name__ == "__main__":
    main()