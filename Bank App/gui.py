# gui.py - three-pane demo: Alice's client | encrypted traffic | Bob's server
#
# Alice and Bob run in one program. Every message goes Alice -> "wire" -> Bob,
# and the wire pane shows exactly what an eavesdropper Trudy would see.

import tkinter as tk
from tkinter import ttk

import bank
import protocol
from integrity import COUNTER_SIZE, TAG_SIZE


def short(b: bytes, n: int = 16) -> str:
    # First n bytes as hex, so long values fit on screen
    h = b.hex()
    return h if len(b) <= n else h[: n * 2] + "..."


class BankApp:
    def __init__(self, root):
        self.root = root
        root.title("CS 492 Secure Banking: Alice / Trudy's view / Bob")

        # crypto setup 
        bank.load()
        master = protocol.load_or_create_master_key()
        self.bob = protocol.BobServer(master)
        self.alice = protocol.AliceClient(master)
        self.last_alice_packet = None            # for the replay demo
        self.tamper_next = tk.BooleanVar(value=False)

        # --- three columns ---
        for col in range(3):
            root.columnconfigure(col, weight=1, uniform="pane")
        root.rowconfigure(0, weight=1)
        self.build_alice(ttk.LabelFrame(root, text="Alice (client)", padding=8))
        self.build_wire(ttk.LabelFrame(root, text="Network: what Trudy sees", padding=8))
        self.build_bob(ttk.LabelFrame(root, text="Bob (bank server)", padding=8))

        self.new_session()

    # layout
    def build_alice(self, frame):
        frame.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        ttk.Label(frame, text="Username").pack(anchor="w")
        self.user_entry = ttk.Entry(frame)
        self.user_entry.insert(0, "alice")
        self.user_entry.pack(fill="x")
        ttk.Label(frame, text="Password").pack(anchor="w")
        self.pass_entry = ttk.Entry(frame, show="*")
        self.pass_entry.pack(fill="x")
        ttk.Button(frame, text="Log in", command=self.do_login).pack(fill="x", pady=(4, 10))

        ttk.Label(frame, text="Amount").pack(anchor="w")
        self.amount_entry = ttk.Entry(frame)
        self.amount_entry.pack(fill="x")
        row = ttk.Frame(frame)
        row.pack(fill="x", pady=4)
        ttk.Button(row, text="Deposit", command=lambda: self.do_amount("DEPOSIT")).pack(side="left", expand=True, fill="x")
        ttk.Button(row, text="Withdraw", command=lambda: self.do_amount("WITHDRAW")).pack(side="left", expand=True, fill="x")
        ttk.Button(frame, text="Check balance", command=lambda: self.send("BALANCE")).pack(fill="x")
        ttk.Button(frame, text="Log out", command=lambda: self.send("LOGOUT")).pack(fill="x", pady=(4, 10))

        ttk.Label(frame, text="Replies from Bob").pack(anchor="w")
        self.alice_log = tk.Text(frame, height=12, width=36, state="disabled", wrap="word")
        self.alice_log.pack(fill="both", expand=True)

    def build_wire(self, frame):
        frame.grid(row=0, column=1, sticky="nsew", padx=4, pady=4)
        self.wire_log = tk.Text(frame, height=30, width=48, state="disabled",
                                wrap="char", font=("Courier", 10))
        self.wire_log.pack(fill="both", expand=True)
        self.wire_log.tag_config("bad", foreground="red")
        self.wire_log.tag_config("info", foreground="gray")
        ttk.Checkbutton(frame, text="Trudy: flip a bit in Alice's next packet",
                        variable=self.tamper_next).pack(anchor="w", pady=(6, 0))
        ttk.Button(frame, text="Trudy: replay Alice's last packet",
                   command=self.replay_last).pack(fill="x", pady=2)
        ttk.Button(frame, text="New session (new nonce, new keys)",
                   command=self.new_session).pack(fill="x", pady=2)

    def build_bob(self, frame):
        frame.grid(row=0, column=2, sticky="nsew", padx=4, pady=4)
        ttk.Label(frame, text="Stored accounts (no passwords!)").pack(anchor="w")
        cols = ("user", "salt", "hash", "balance", "failed")
        self.table = ttk.Treeview(frame, columns=cols, show="headings", height=6)
        for c, w in zip(cols, (60, 90, 90, 60, 45)):
            self.table.heading(c, text=c)
            self.table.column(c, width=w, anchor="w")
        self.table.pack(fill="x")
        ttk.Button(frame, text="Unlock selected account", command=self.unlock_selected).pack(fill="x", pady=4)
        ttk.Label(frame, text="Bob's log").pack(anchor="w")
        self.bob_log = tk.Text(frame, height=16, width=40, state="disabled", wrap="word")
        self.bob_log.pack(fill="both", expand=True)
        self.bob_log.tag_config("bad", foreground="red")
        self.refresh_table()

    # helpers
    def write(self, widget, text, tag=None):
        widget.config(state="normal")
        widget.insert("end", text + "\n", tag)
        widget.see("end")
        widget.config(state="disabled")

    def show_packet(self, direction, packet, tag=None):
        counter = int.from_bytes(packet[:COUNTER_SIZE], "big")
        ciphertext = packet[COUNTER_SIZE:-TAG_SIZE]
        mac = packet[-TAG_SIZE:]
        self.write(self.wire_log,
                   f"{direction}  ctr={counter}\n"
                   f"  ct  = {ciphertext.hex()}\n"
                   f"  mac = {short(mac)}", tag)

    def refresh_table(self):
        self.table.delete(*self.table.get_children())
        for name, info in bank.users.items():
            self.table.insert("", "end", iid=name, values=(
                name, short(info["salt"], 6), short(info["hash"], 6),
                info["balance"], info.get("failed", 0)))

    # the core flow
    def new_session(self):
        nonce = self.bob.start_session()
        self.alice.connect(nonce)
        self.last_alice_packet = None
        self.write(self.wire_log, f"--- new session, nonce = {nonce.hex()} (sent in the clear) ---", "info")
        self.write(self.bob_log, "New session started; keys derived from master key + nonce")

    def send(self, text):
        packet = self.alice.request(text)                   # encrypt + MAC
        if self.tamper_next.get():                          # box is ticked
            packet = bytearray(packet)                      # bytes can't be changed, bytearray can
            packet[COUNTER_SIZE] ^= 0x01                    # flip one bit of the first ciphertext byte
            packet = bytes(packet)
            self.tamper_next.set(False)                     # untick: only tamper with one packet
            self.write(self.wire_log, "Trudy flipped a bit!", "bad")
        self.last_alice_packet = packet
        self.deliver(packet)

    def deliver(self, packet):
        self.show_packet("Alice -> Bob", packet)
        reply = self.bob.handle_packet(packet)               # verify, decrypt, act
        if reply is None:
            self.write(self.bob_log, f"REJECTED packet: {self.bob.last_error}", "bad")
            self.write(self.alice_log, "(no reply: Bob dropped the message)")
            return
        self.write(self.bob_log, f"Accepted request, user = {self.bob.user}")
        self.show_packet("Bob -> Alice", reply)
        self.write(self.alice_log, self.alice.read_reply(reply))
        self.refresh_table()

    # buttons
    def do_login(self):
        self.send(f"LOGIN {self.user_entry.get()} {self.pass_entry.get()}")
        self.pass_entry.delete(0, "end")                     # don't leave it on screen

    def do_amount(self, command):
        self.send(f"{command} {self.amount_entry.get().strip()}")

    def replay_last(self):
        if self.last_alice_packet is None:
            self.write(self.wire_log, "Nothing to replay yet", "info")
            return
        self.write(self.wire_log, "Trudy re-sends an old packet!", "bad")
        self.deliver(self.last_alice_packet)

    def unlock_selected(self):
        for name in self.table.selection():
            bank.unlock(name)
            self.write(self.bob_log, f"Unlocked {name}")
        self.refresh_table()


if __name__ == "__main__":
    root = tk.Tk()
    BankApp(root)
    root.mainloop()
