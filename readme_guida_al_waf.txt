========================================================================
              WAF (WEB APPLICATION FIREWALL) - REVERSE PROXY
========================================================================

1. DESCRIZIONE DEL PROGETTO
------------------------------------------------------------------------
Questo progetto implementa un Web Application Firewall (WAF) funzionante
come Reverse Proxy HTTP a livello applicativo (Layer 7), dotato di:
- Motore di ispezione basato su Flask e Regex (XSS, SQLi, Path Traversal).
- Interfaccia grafica desktop (Tkinter) con sistema di login/registrazione.
- Dashboard in tempo reale per il monitoraggio delle richieste bloccate.
- Gestione dinamica dei pattern di blocco e archiviazione automatica dei log.
- Un mini-server web di test (backend_test.py) per simulare attacchi reali.


2. REQUISITI DI SISTEMA
------------------------------------------------------------------------
- Python 3.8 o superiore
- Visual Studio Code (consigliato, con estensione "Python" di Microsoft)
- Librerie Python esterne:
  * flask (include werkzeug)
  * requests
- Browser web (Chrome, Firefox, Edge, ecc.)


3. STRUTTURA DELLA CARTELLA DI PROGETTO
------------------------------------------------------------------------
File principali:
  - waf.py                  -> Codice del WAF e dell'interfaccia grafica
  - backend_test.py         -> Sito web di prova (porta 8080)
  - readme.txt              -> Questo file di documentazione

File e cartelle generati automaticamente al primo avvio:
  - db.txt                  -> Utenti registrati (password salvate con hash)
  - BLOCKED_PATTERNS.txt    -> Elenco delle regole/regex bloccate dal WAF
  - blocked_requests.csv    -> Storico delle richieste bloccate
  - Controllo Log/          -> Cartella contenente i log compressi (.zip)


4. INSTALLAZIONE E CONFIGURAZIONE (TRAMITE TERMINALE VS CODE)
------------------------------------------------------------------------
Passo 1: Apri la cartella del progetto in Visual Studio Code e apri il
         terminale integrato (Terminale > Nuovo terminale).

Passo 2: Crea l'ambiente virtuale Python nella cartella del progetto:
         - Windows:       python -m venv .venv
         - macOS / Linux: python3 -m venv .venv

Passo 3: Attiva l'ambiente virtuale:
         - Windows (PowerShell): .\.venv\Scripts\Activate.ps1
         - Windows (CMD):        .\.venv\Scripts\activate.bat
         - macOS / Linux:        source .venv/bin/activate

         (Nota: se PowerShell blocca lo script, esegui prima:
          Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser)

Passo 4: Collega l'ambiente virtuale a VS Code:
         Premi Ctrl + Shift + P -> cerca "Python: Select Interpreter"
         -> seleziona la voce contenente ".venv".

Passo 5: Installa le librerie necessarie (con (.venv) attivo):
         pip install flask requests

Passo 6: Verifica l'installazione:
         python -c "import flask, werkzeug, requests, tkinter; print('OK!')"


5. AVVIO DEL PROGRAMMA
------------------------------------------------------------------------
Per testare il WAF in modalità Reverse Proxy sono necessari due terminali
aperti contemporaneamente in VS Code (entrambi con (.venv) attivo):

TERMINALE 1 - Avvio del sito web di test (Backend):
  python backend_test.py
  (Il backend risponderà su http://127.0.0.1:8080)

TERMINALE 2 - Avvio del WAF:
  python waf.py

ACCESSO ALLA DASHBOARD:
  1. Al primo avvio clicca su "Registrati" per creare un account (max 3 utenti).
     Requisiti credenziali:
     - Username: 5-16 caratteri alfanumerici (es. admin01)
     - Password: 10-20 caratteri, almeno 1 maiuscola, 1 numero e 1 simbolo
       tra !@#$%^&* (es. PasswordWaf1!)
  2. Effettua il Login con le credenziali appena create.
  3. Nella dashboard verifica le impostazioni:
     - Porta WAF: 5000
     - Target Backend URL: http://127.0.0.1:8080
  4. Clicca su "Avvia WAF". Lo stato diventerà "ATTIVO (:5000)".


6. COME TESTARE IL FUNZIONAMENTO
------------------------------------------------------------------------
Apri il browser e visita l'indirizzo del WAF (NON quello del backend):
  http://127.0.0.1:5000/

- Test richiesta legittima:
  Scrivi una parola normale nella barra di ricerca e premi "Invia GET".
  La richiesta supera il WAF e il backend mostra un riquadro verde (200 OK).

- Test attacchi (XSS, SQL Injection, Path Traversal, JSON):
  Usa i pulsanti rossi nella pagina di test per inviare payload malevoli.
  Il WAF bloccherà la richiesta restituendo "403 Forbidden" e registrerà
  l'evento in tempo reale nella tabella della dashboard e nel file CSV.


7. GESTIONE FILTRI E ARCHIVIAZIONE LOG
------------------------------------------------------------------------
- Filtri: Clicca su "Gestisci Filtri" nella dashboard per aggiungere o
  rimuovere pattern (testo semplice o espressioni regolari). Ricorda di
  cliccare "Salva su file" per rendere permanenti le modifiche in
  BLOCKED_PATTERNS.txt.
- Log: Quando clicchi "Ferma WAF" o chiudi il programma, il file di log
  della sessione viene automaticamente compresso in formato .zip dentro
  la cartella "Controllo Log/" e il file .txt originale viene rimosso.


8. RISOLUZIONE PROBLEMI COMUNI
------------------------------------------------------------------------
- Errore "502 Bad Gateway" nel browser:
  Il WAF ha consentito la richiesta, ma backend_test.py non è avviato o
  gira su una porta diversa da quella indicata in "Target Backend URL".

- Errore di login dopo un aggiornamento del codice:
  Elimina il vecchio file db.txt e registra nuovamente l'utente.

- Errore "ModuleNotFoundError: No module named 'tkinter'" (solo Linux):
  Installa il pacchetto di sistema: sudo apt install python3-tk