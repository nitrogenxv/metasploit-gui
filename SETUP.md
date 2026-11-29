# Setup: Metasploit (WSL/Kali) + GUI (Windows)

Το Metasploit τρέχει καλύτερα σε Linux. Το σχέδιο: Metasploit + `msfrpcd`
(το RPC daemon του) μέσα σε WSL2/Kali, και το Python/Tkinter GUI τρέχει
κανονικά στα Windows, μιλώντας του `msfrpcd` μέσω δικτύου (MessagePack RPC).

Χρήση μόνο σε συστήματα για τα οποία έχεις άδεια (lab, CTF, δικό σου
pentest engagement).

## 1. Εγκατάσταση WSL2 + Kali Linux

Σε PowerShell **ως Administrator**:

```powershell
wsl --install -d kali-linux
```

Μετά το reboot (αν ζητηθεί), άνοιξε το "Kali Linux" από το Start Menu μία
φορά για να ολοκληρωθεί το setup (θα σου ζητήσει username/password για το
Linux user — διαφορετικό από τον Windows λογαριασμό σου).

## 2. Εγκατάσταση Metasploit μέσα στο Kali

Μέσα στο terminal του Kali (ή `wsl -d kali-linux` από PowerShell):

```bash
sudo apt update && sudo apt install -y metasploit-framework
```

## 3. Εκκίνηση msfrpcd (μέσα στο Kali)

```bash
msfrpcd -U msf -P ΒΑΛΕ_ΔΙΚΟ_ΣΟΥ_PASSWORD -a 127.0.0.1 -p 55553
```

Κρατά το terminal ανοιχτό (τρέχει στο foreground). Για να τρέχει στο
background μέσα στην ίδια WSL session:

```bash
nohup msfrpcd -U msf -P ΒΑΛΕ_ΔΙΚΟ_ΣΟΥ_PASSWORD -a 127.0.0.1 -p 55553 > msfrpcd.log 2>&1 &
```

Σημείωση: το `msfrpcd` χρησιμοποιεί SSL (self-signed cert) by default —
άφησε το checkbox "SSL" τσεκαρισμένο στο GUI.

## 4. Εγκατάσταση & εκκίνηση του GUI (στα Windows)

Στο PowerShell (Windows, **όχι** μέσα στο WSL):

```powershell
pip install -r requirements.txt
python msf_gui.py
```

Στο παράθυρο Connect βάλε:
- Host: `127.0.0.1`
- Port: `55553`
- User: `msf`
- Password: ό,τι έβαλες στο βήμα 3
- SSL: τσεκαρισμένο

## Αν το 127.0.0.1 δεν συνδέεται

Στα Windows 11 η προεπιλογή (localhost forwarding) προωθεί αυτόματα τις
θύρες του WSL2 στο `127.0.0.1` των Windows, οπότε συνήθως δουλεύει εξ
αρχής. Αν δεν δουλέψει:

```powershell
wsl hostname -I
```

και βάλε αυτή την IP (του WSL) ως Host στο GUI αντί για `127.0.0.1`.

## Μετά τη σύνδεση

Το GUI έχει 4 tabs:
- **Modules**: αναζήτηση exploit/auxiliary/post/payload/encoder/nop modules, set options (διπλό κλικ σε τιμή), Run.
- **Console**: ζωντανό `msfconsole` — πληκτρολόγησε οποιαδήποτε εντολή κανονικά· είναι το fallback για οτιδήποτε το Modules tab δεν καλύπτει καθαρά.
- **Sessions**: λίστα active sessions, kill session.
- **Jobs**: background jobs, kill job.
