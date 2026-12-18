import tkinter as tk
from tkinter import ttk, messagebox
from .store import (init_db, get_stats, recent_events, add_domain, export_csv,
                    discovered_domains, export_discovery_csv, network_flows,
                    network_stats, export_network_csv)
from .capture import WindowsCaptureService
from .policy import PROFILES, get_settings, save_settings
from .protection import Protection

BG = "#101820"; PANEL = "#1b2935"; TEXT = "#edf4f7"; MUTED = "#a9bac5"
GREEN = "#28c79a"; AMBER = "#f2bd55"; RED = "#ef7373"

class App:
    def __init__(self, root):
        self.root = root
        self.service = WindowsCaptureService()
        self.protection = Protection()
        self.blocking_active = False
        self.root.title("VigiaDNS — Proteção e monitoramento de rede")
        self.root.geometry("1320x820"); self.root.minsize(1050, 680); self.root.configure(bg=BG)
        self.style = ttk.Style(); self.style.theme_use("clam")
        self.style.configure("Treeview", background=PANEL, foreground=TEXT, fieldbackground=PANEL, rowheight=25)
        self.style.configure("Treeview.Heading", background="#263b4a", foreground=TEXT)
        self.style.configure("TNotebook", background=BG, borderwidth=0)
        self.style.configure("TNotebook.Tab", padding=(14, 8))
        self.build(); self.refresh(); self.root.protocol("WM_DELETE_WINDOW", self.close)

    def build(self):
        header = tk.Frame(self.root, bg=BG); header.pack(fill="x", padx=22, pady=(18, 8))
        tk.Label(header, text="VigiaDNS", bg=BG, fg=TEXT, font=("Segoe UI", 23, "bold")).pack(side="left")
        tk.Label(header, text="Captura automática · sem configurar DNS", bg=BG, fg=MUTED,
                 font=("Segoe UI", 10)).pack(side="left", padx=14, pady=(9, 0))
        self.status = tk.Label(header, text="● PARADO", bg=BG, fg=AMBER, font=("Segoe UI", 10, "bold"))
        self.status.pack(side="right", padx=8)

        controls = tk.Frame(self.root, bg=PANEL, padx=14, pady=12); controls.pack(fill="x", padx=22, pady=8)
        self.start_btn = tk.Button(controls, text="Iniciar captura automática", command=self.start,
            bg=GREEN, fg="#08251e", relief="flat", padx=18, pady=8, font=("Segoe UI", 10, "bold"))
        self.start_btn.pack(side="left", padx=(0, 8))
        tk.Button(controls, text="Parar captura", command=self.stop, bg="#405463", fg=TEXT,
                  relief="flat", padx=16, pady=8).pack(side="left", padx=4)
        tk.Label(controls, text="PROTEÇÃO", bg=PANEL, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(side="left", padx=(18,5))
        current_profile=get_settings()['profile']
        self.profile_var=tk.StringVar(value={"leve":"Leve","medio":"Médio","alto":"Alto"}.get(current_profile,"Leve"))
        self.profile_box=ttk.Combobox(controls,textvariable=self.profile_var,values=["Leve","Médio","Alto"],state="readonly",width=9)
        self.profile_box.pack(side="left", padx=4)
        self.profile_box.bind("<<ComboboxSelected>>",self.change_profile)
        self.block_btn=tk.Button(controls,text="Ativar bloqueio",command=self.enable_blocking,bg=GREEN,fg="#08251e",relief="flat",padx=13,pady=8,font=("Segoe UI",9,"bold"))
        self.block_btn.pack(side="left",padx=5)
        tk.Button(controls,text="Desativar / restaurar DNS",command=self.disable_blocking,bg="#7a3940",fg=TEXT,relief="flat",padx=10,pady=8).pack(side="left",padx=4)
        tk.Button(controls, text="Exportar conexões CSV", command=self.export_network, bg="#405463",
                  fg=TEXT, relief="flat", padx=12, pady=8).pack(side="right", padx=4)
        tk.Button(controls, text="Exportar eventos", command=self.export_events, bg="#405463",
                  fg=TEXT, relief="flat", padx=12, pady=8).pack(side="right", padx=4)

        cards = tk.Frame(self.root, bg=BG); cards.pack(fill="x", padx=22, pady=9)
        self.metrics = {}
        for key, label, color in [("packets", "PACOTES CAPTURADOS", GREEN),
                                  ("ips", "IPS REMOTOS", TEXT),
                                  ("flows", "FLUXOS OBSERVADOS", AMBER),
                                  ("unique", "DOMÍNIOS IDENTIFICADOS", TEXT)]:
            card = tk.Frame(cards, bg=PANEL, padx=15, pady=11); card.pack(side="left", fill="both", expand=True, padx=(0, 9))
            tk.Label(card, text=label, bg=PANEL, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(anchor="w")
            value = tk.Label(card, text="0", bg=PANEL, fg=color, font=("Segoe UI", 23, "bold"))
            value.pack(anchor="w", pady=(4, 0)); self.metrics[key] = value

        note = tk.Frame(self.root, bg="#302b1e", padx=12, pady=8); note.pack(fill="x", padx=22, pady=(1, 8))
        tk.Label(note, text="BLOQUEIO DNS REVERSÍVEL — PERFIL CONFIGURÁVEL", bg="#302b1e",
                 fg=AMBER, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(note, text="Ao ativar, o DNS IPv4 dos adaptadores ativos é direcionado ao filtro local. O DNS original é salvo para restauração. DoH/DoT de aplicativos, VPNs, ECH e anúncios servidos pelo mesmo domínio do conteúdo podem escapar. A captura passiva continua separada do bloqueio.",
                 bg="#302b1e", fg=TEXT, wraplength=1240, justify="left").pack(anchor="w", pady=(2, 0))

        body = tk.Frame(self.root, bg=BG); body.pack(fill="both", expand=True, padx=22, pady=(3, 18))
        notebook = ttk.Notebook(body); notebook.pack(fill="both", expand=True)
        conn_tab = tk.Frame(notebook, bg=PANEL); domain_tab = tk.Frame(notebook, bg=PANEL); event_tab = tk.Frame(notebook, bg=PANEL)
        notebook.add(conn_tab, text="Conexões observadas"); notebook.add(domain_tab, text="Domínios identificados"); notebook.add(event_tab, text="Eventos recentes")
        self.network_tree = self.make_tree(conn_tab, [
            ("last", "ÚLTIMA ATIVIDADE UTC", 145), ("ip", "IP REMOTO", 155), ("port", "PORTA", 65),
            ("proto", "PROTOCOLO", 85), ("direction", "DIREÇÃO", 75), ("domain", "DOMÍNIO", 190),
            ("app", "PROCESSO", 155), ("pid", "PID", 60), ("packets", "PACOTES", 75), ("bytes", "BYTES", 85)])
        domain_actions=tk.Frame(domain_tab,bg=PANEL); domain_actions.pack(fill="x",padx=10,pady=7)
        tk.Button(domain_actions,text="Liberar domínio selecionado",command=self.allow_selected_domain,bg="#405463",fg=TEXT,relief="flat",padx=12,pady=6).pack(side="left")
        tk.Button(domain_actions,text="Bloquear domínio selecionado",command=self.block_selected_domain,bg="#704047",fg=TEXT,relief="flat",padx=12,pady=6).pack(side="left",padx=6)
        self.discovery_tree = self.make_tree(domain_tab, [
            ("domain", "DOMÍNIO", 310), ("count", "OBSERVAÇÕES", 100), ("last", "ÚLTIMA VEZ UTC", 180), ("source", "ORIGEM", 120)])
        self.events_tree = self.make_tree(event_tab, [
            ("time", "HORÁRIO UTC", 150), ("domain", "NOME", 250), ("source", "FONTE", 110), ("detail", "DETALHE", 650)])

        footer = tk.Frame(self.root, bg=BG); footer.pack(fill="x", padx=22, pady=(0, 12))
        tk.Label(footer, text="Perfis aplicam regras por domínio; IPs compartilhados nunca são bloqueados automaticamente.",
                 bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(side="left")
        tk.Button(footer, text="Abrir pasta de logs", command=self.open_logs, bg="#405463", fg=TEXT,
                  relief="flat", padx=12, pady=6).pack(side="right")

    def make_tree(self, parent, columns):
        wrap = tk.Frame(parent, bg=PANEL); wrap.pack(fill="both", expand=True, padx=5, pady=5)
        tree = ttk.Treeview(wrap, columns=[c[0] for c in columns], show="headings", height=15)
        for col, title, width in columns:
            tree.heading(col, text=title); tree.column(col, width=width, anchor="w")
        y = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview); tree.configure(yscrollcommand=y.set)
        tree.pack(side="left", fill="both", expand=True); y.pack(side="right", fill="y")
        return tree

    def start(self):
        try:
            self.service.start()
            self.status.config(text="● CAPTURA ATIVA", fg=GREEN)
            self.start_btn.config(state="disabled")
        except Exception as exc:
            messagebox.showerror("Não foi possível iniciar a captura", str(exc))

    def stop(self):
        self.service.stop(); self.status.config(text="● PARADO", fg=AMBER); self.start_btn.config(state="normal")

    def _selected_domain(self):
        selected=self.discovery_tree.selection()
        if not selected: return ""
        values=self.discovery_tree.item(selected[0],"values")
        return str(values[0]) if values else ""

    def allow_selected_domain(self):
        domain=self._selected_domain()
        if not domain: messagebox.showwarning("Selecione um domínio","Escolha um domínio na tabela primeiro."); return
        try:
            add_domain("allowlist",domain)
            messagebox.showinfo("Domínio liberado",f"{domain} foi adicionado à lista de permissões. A liberação vale imediatamente para novas consultas.")
        except Exception as exc: messagebox.showerror("Erro",str(exc))

    def block_selected_domain(self):
        domain=self._selected_domain()
        if not domain: messagebox.showwarning("Selecione um domínio","Escolha um domínio na tabela primeiro."); return
        try:
            add_domain("blocklist",domain)
            messagebox.showinfo("Domínio bloqueado",f"{domain} foi adicionado à lista personalizada de bloqueio.")
        except Exception as exc: messagebox.showerror("Erro",str(exc))

    def change_profile(self, _event=None):
        key={"Leve":"leve","Médio":"medio","Alto":"alto"}.get(self.profile_var.get(),"leve")
        save_settings(profile=key)
        messagebox.showinfo("Perfil atualizado", PROFILES[key]['description']+"\n\nA alteração vale para as próximas consultas DNS.")

    def enable_blocking(self):
        if self.blocking_active: return
        try:
            message=self.protection.enable()
            self.blocking_active=True
            save_settings(blocking_enabled=True)
            self.block_btn.config(text="BLOQUEIO ATIVO",state="disabled",bg="#245c4c")
            self.status.config(text="● PROTEÇÃO DNS ATIVA",fg=GREEN)
            messagebox.showinfo("Proteção ativada",message+"\n\nO diagnóstico automático roda em segundo plano (veja o painel web para o resultado).")
        except Exception as exc:
            messagebox.showerror("Não foi possível ativar o bloqueio",str(exc))

    def disable_blocking(self):
        try:
            message=self.protection.disable()
            self.blocking_active=False
            save_settings(blocking_enabled=False)
            self.block_btn.config(text="Ativar bloqueio",state="normal",bg=GREEN)
            self.status.config(text="● DNS RESTAURADO",fg=AMBER)
            messagebox.showinfo("DNS restaurado",message)
        except Exception as exc:
            messagebox.showerror("Falha ao restaurar DNS",str(exc))

    def refresh(self):
        stats = network_stats(); domain_stats = get_stats()
        values = {"packets": stats["packets"], "ips": stats["ips"], "flows": stats["flows"], "unique": domain_stats["unique"]}
        for key, label in self.metrics.items(): label.config(text=f"{values.get(key, 0):,}")
        if self.blocking_active:
            self.status.config(text="● PROTEÇÃO DNS ATIVA", fg=GREEN)
        elif self.service.error:
            self.status.config(text="● ERRO NA CAPTURA", fg=RED)
        elif self.service.running:
            self.status.config(text="● CAPTURA ATIVA", fg=GREEN)
        elif self.service.status == "Parado":
            self.status.config(text="● PARADO", fg=AMBER)
        for tree in (self.network_tree, self.discovery_tree, self.events_tree):
            for item in tree.get_children(): tree.delete(item)
        for row in network_flows(500):
            self.network_tree.insert("", "end", values=(row["last_seen"][11:19], row["remote_ip"], row["remote_port"],
                row["protocol"], row["direction"], row["domain"] or "—", row["process_name"] or "Não identificado",
                row["pid"] or "—", row["packets"], row["bytes"]))
        for row in discovered_domains(1000):
            self.discovery_tree.insert("", "end", values=(row["domain"], row["query_count"], row["last_seen"][11:19], row["last_action"]))
        for row in recent_events(200):
            self.events_tree.insert("", "end", values=(row["timestamp"][11:19], row["domain"], row["qtype"], row["detail"] or ""))
        self.root.after(1800, self.refresh)

    def export_events(self):
        path = export_csv(); messagebox.showinfo("Exportação concluída", f"Arquivo salvo em:\n{path}")
    def export_network(self):
        path = export_network_csv(); messagebox.showinfo("Exportação concluída", f"Arquivo salvo em:\n{path}")
    def open_logs(self):
        import os
        from .store import LOG_DIR
        os.startfile(str(LOG_DIR))
    def close(self):
        self.service.stop()
        try: self.protection.shutdown()
        except Exception: pass
        self.root.destroy()

def run_app():
    init_db(); root = tk.Tk(); App(root); root.mainloop()
