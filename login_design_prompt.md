# Prompt — φτιάξε ένα εντυπωσιακό animated login screen

> Αντίγραψε όλο το παρακάτω σε μια νέα συνομιλία. Επίσης επισύναψε τα αρχεία
> `msf_gui.py` και `icon.png` από τον φάκελο του project.

---

Έχω ένα Python **Tkinter** desktop app ( "Metasploit GUI") που συνδέεται σε ένα
Metasploit RPC daemon. Χρησιμοποιεί το theme **sv-ttk** (dark). Θέλω να
αντικαταστήσεις **μόνο την αρχική οθόνη σύνδεσης** με ένα εντυπωσιακό,
animated login screen — τα υπόλοιπα tabs να μείνουν ως έχουν.

## Τι υπάρχει τώρα (μην το χαλάσεις)

Η κλάση είναι `class MsfGui(tk.Tk)`. Η τρέχουσα σύνδεση φτιάχνεται στη μέθοδο
`_build_connect_tab(self)` και πρέπει να παραμείνουν **ακριβώς** αυτά τα ονόματα
γιατί τα χρησιμοποιεί η υπόλοιπη εφαρμογή:

- `self.vars["Host"]`, `self.vars["Port"]`, `self.vars["User"]`,
  `self.vars["Password"]` → `tk.StringVar` (defaults: 127.0.0.1 / 55553 / msf / "")
- `self.ssl_var` → `tk.BooleanVar(value=True)`
- Το κουμπί σύνδεσης καλεί `self._connect()` (υπάρχει ήδη· κάνει την πραγματική
  σύνδεση και, αν πετύχει, καταστρέφει το `self.connect_frame` και χτίζει το main UI).
- Το root περιέχει ήδη ένα frame `self.connect_frame` που καταστρέφεται στο connect.

## Τι θέλω να φτιάξεις

Μια **εντυπωσιακή** login οθόνη, σε hacker/exploit αισθητική:

- **Πρωτότυπο έμβλημα** (ΟΧΙ το κατοχυρωμένο λογότυπο του Metasploit/Rapid7):
  ένα νέον "aperture" δαχτυλίδι με terminal glyph `>_` στο κέντρο (δες το
  `icon.png` για ύφος/χρώματα — το αναπαράγεις ως δικό σου σχέδιο, όχι εμπορικό σήμα).
- **Animated background** σε `tk.Canvas`: διάλεξε ένα — matrix-style rain,
  scanning grid, ή pulsing concentric rings — διακριτικό, να μη ζαλίζει.
- **Glitch / typewriter** εμφάνιση του τίτλου.
- **Neon-styled** πεδία (Host/Port/User/Password + SSL checkbox) και ένα Connect
  κουμπί με hover/press feedback (λάμψη/scale).
- Μικρό "status" label για μηνύματα σφάλματος (όπως το σημερινό `self.status_lbl`).

## Σκληροί περιορισμοί (τεχνικά)

- **Μόνο** Python stdlib + `tkinter`/`ttk` + `sv_ttk` (ήδη εγκατεστημένο). Αν
  προτείνεις κάτι άλλο, πες το ρητά — προτιμώ μηδέν νέα dependencies.
- Πλατφόρμα: **Windows**. Γραμματοσειρές: Segoe UI / Consolas.
- Τα animations με `canvas.after(...)` loops — **ποτέ** `time.sleep` στο main thread,
  ποτέ block. Σταμάτα/καθάρισε τα after-loops όταν γίνεται connect (αλλιώς σκάει
  όταν καταστραφεί ο canvas).
- Κράτα **ίδια** τα `self.vars[...]`, `self.ssl_var`, την κλήση `self._connect()`,
  και το `self.connect_frame` (ή αντικατάστησέ το με δικό σου frame που κρατάς σε
  `self.connect_frame`).
- Υποστήριξε Enter = connect.

## Παραδοτέο

Δώσε μου **drop-in αντικατάσταση** της `_build_connect_tab(self)` (μαζί με τυχόν
βοηθητικές μεθόδους π.χ. `_animate_login`, `_draw_emblem`) που μπορώ να κολλήσω
στο `msf_gui.py` στη θέση της υπάρχουσας, χωρίς άλλες αλλαγές. Αν χρειάζεσαι
νέα imports, πες μου ακριβώς ποια και πού.

Κράτα τον κώδικα καθαρό και σχολιασμένο στα κρίσιμα σημεία.
