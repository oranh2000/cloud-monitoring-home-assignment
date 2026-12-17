#email phishing detector,scans email content for common phishing indicators and alerts the user to potential phishing attempts.


import sys
import email
from email import policy
import re
import ipaddress
from urllib.parse import urlparse
import email.utils
import json
import os
from datetime import datetime

#dictionaries of indicators for checks

BRANDS = {  #dictionary : brand name -> its real domain
    "paypal": "paypal.com", "apple": "apple.com", "microsoft": "microsoft.com",
    "google": "google.com", "amazon": "amazon.com", "netflix": "netflix.com",
    "facebook": "facebook.com", "dhl": "dhl.com",
}
FAKE_LETTERS = {"rn": "m", "vv": "w", "0": "o", "1": "l", "3": "e", "5": "s"}  # paypa1 -> paypal
SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "cutt.ly"}
BAD_ENDINGS = {"xyz", "top", "tk", "ml", "ga", "click", "zip", "ru", "icu"}

SUSPICIOUS_WORDS = [
    "urgent", "immediately", "act now", "within 24 hours", "account has been locked",
    "account will be closed", "unusual activity", "verify your account",
    "confirm your password", "login to your account", "reset your password",
    "gift card", "wire transfer", "you have won", "lottery", "dear customer", "dear user",
]

DANGEROUS_FILES = {"exe", "scr", "bat", "cmd", "js", "vbs", "ps1", "jar", "msi", "hta", "lnk", "iso"}
MACRO_FILES = {"docm", "xlsm", "pptm"}
ARCHIVE_FILES = {"zip", "rar", "7z"}

HISTORY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "history.json")

# step 1 - reading the email from the txt file

def read_email(text): #splits the email text into sender,subject, body and attachment names.
    msg = email.message_from_string(text, policy=policy.default) #splits the text into headers and parts
    body, attachments = "", [] #creates an empty string for the text, and a list for the attachments.

    if msg["From"] or msg["Subject"]: #text has headers
        for part in msg.walk(): #goes through each part of the text, part by part
            if part.is_multipart(): # only containing other parts, with no content of its own
                continue
            if part.get_filename(): #if the part contains a file name
                attachments.append(part.get_filename()) #add to attachment list
            elif part.get_content_type().startswith("text/"): # if a part contains text
                body += part.get_content() + "\n" 
    else: #just a plain text with no headers
        body = text
#find attachment names that are written as text in the email, re.findall(pattern, body, options)
    for line in re.findall(r"^attachments?:\s*(.+)$", body, re.IGNORECASE | re.MULTILINE): 
        attachments += [name.strip() for name in line.split(",")] #return attachments


    return {
        "from": str(msg["From"] or ""),
        "reply_to": str(msg["Reply-To"] or ""),
        "subject": str(msg["Subject"] or ""),
        "body": body, 
        "attachments": attachments,
    }

#step 2 - checking the email contents for phishing

#test 1
def check_domain(domain):
    for real_domain in BRANDS.values(): #real domains
        if domain == real_domain or domain.endswith("." + real_domain): # domain is the same or  matches a subdomain of the real site
            return None #its the real deal.

    for word in re.split(r"[.-]", domain): #cut the domain at each '.' and '-'
        if word in BRANDS:
            return f"uses the name '{word}' but it's not {BRANDS[word]}" #the brand name is inside the domain but its not the real domain

        fixed = word #checking for look alike addresses
        for fake, real_letter in FAKE_LETTERS.items():
            fixed = fixed.replace(fake, real_letter) #recreating the fixed name based on known substitutions
        if fixed in BRANDS:
            return f"imitates {BRANDS[fixed]} using look alike characters"
    return None

#test 2     
def check_links(mail, found):
    """searches the body for links, sorts them in a list, and removes duplicates, the url is different each time"""
    for url in set(re.findall(r"https?://[^\s<>\"']+", mail["body"])): 
        host = (urlparse(url).hostname or "").lower() #takes out the site name from the link

        try: #try to run the ip address
            ipaddress.ip_address(host) #if its an ip address
            found.append((25, f"Suspicious link: points to an IP address ({url})"))
            continue #check the next url
        except ValueError: # don't crash if there's an error (not an ip)
            pass

        reason = check_domain(host) #if its not an ip, lets run it through check domain
        if reason: #if true
            found.append((25, f"suspicious link: {host} {reason}"))
        if host.split(".")[-1] in BAD_ENDINGS: #splits at every dot and takes the ending, searches for it in known bad endings
            found.append((10, f"suspicious link: uncommon domain ending ({host})"))
        if host in SHORTENERS: #check for link shortening services
            found.append((10, f"suspicious link: shortened link hides the real address ({url})"))
#test 3
def check_sender(mail, found):
    name, address = email.utils.parseaddr(mail["from"]) #splits the "from" address into 2 pieces
    domain = address.split("@")[-1].lower() #cut the address at the @ sign and takes the last piece
    if not domain: #if there no address at all, there's nothing to check
        return 

    reason = check_domain(domain)
    if reason:
        found.append((35, f"spoofed sender: {domain} {reason}")) #highest score, because its a fake sender, hence direct impersonation
    else:
        for brand, real in BRANDS.items(): #going through each pair
            if brand in name.lower() and not domain.endswith(real): #brand name in the address, but the domain does'nt end with the real name
                found.append((25, f"Spoofed sender: name says '{name}' but the email is from {domain}"))

    reply_domain = email.utils.parseaddr(mail["reply_to"])[1].split("@")[-1].lower() #doing a similar check for the reply address
    if reply_domain and reply_domain != domain: #the reply domain is different, and that's suspicious
        found.append((15, f"Spoofed sender: replies go to a different domain ({reply_domain})"))

#test 4
def check_wording(mail ,found):
    text = (mail["subject"] + " " +mail["body"]).lower() #joins the subject and bod into one text
    words = [w for w  in SUSPICIOUS_WORDS if w in text] #list comprehension to check for suspicious words in our text
    if words:
        points = min(10*len(words), 30) #assign 10 points for every word detected, max of 30 points
        found.append((points, "Suspicious wording: " + ", ".join(f'"{w}"' for w in words)))

#test 5
def check_attachments(mail, found): #check every attachment file type
    for name in mail["attachments"]:
        parts = name.lower().split(".") #
        ext = parts[-1] #extract the file type in lower case
        if ext in DANGEROUS_FILES: #program file, highest risk, can install malware
            found.append((35, f"Dangerous attachment: {name} is a program file")) 
        elif ext in MACRO_FILES: #dangerous, can contain hidden code
            found.append((25, f"Dangerous attachment: {name} can contain macros"))
        elif ext in ARCHIVE_FILES: #compressed file, can hide a program inside.
            found.append((10, f"Risky attachment: {name} is a compressed archive"))

        if len(parts) > 2  and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}: 
            #if  the name has more than 2 pieces, it has at least 2 dots, and the szecond to last  piece is a document type
            found.append((20, f"Dangerous attachment: {name} pretends to be a .{parts[-2]} file"))
        
#step 4 - history of actions

def load_history(): #read past scans
    """Read all past scans from the history file."""
    if not os.path.exists(HISTORY_FILE):
        return []  #if history.json doesnt exist, return an empty list
    with open(HISTORY_FILE) as f: #open the file for reading
        return json.load(f) #read the json text and turn it back to a python list of dictionaries


def save_history(name, score, verdict):
    """Add one scan to the history file."""
    history = load_history() #load all past scans into a list
    history.append({ 
        "time": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "email": name,
        "score": score,
        "verdict": verdict,
    })
    #add one new dictionary for the current test
    with open(HISTORY_FILE, "w") as f: #open the file for writing
        json.dump(history, f, indent=2) #turn the python list to json text and write to the file.

def history_text():
    """The history as readable text, one scan per line."""
    lines = [f"{h['time']}  {h['score']:>3}  {h['verdict']:<16} {h['email']}"
             for h in load_history()]
    #for each scan, it builds a line of text with all the details.
    return "\n".join(lines) or "No scans yet."

#step 5 - analyze: run all checks and calculate the risk score
def analyze(text):
    """Give it email text, get back the result as a dictionary."""
    mail = read_email(text) #splits the email into a dictionary (from, reply_to, subject, body, attachments)

    found = [] # every problem we find: (points, reason), create an empty list
    check_links(mail, found)
    check_sender(mail, found)
    check_wording(mail, found)
    check_attachments(mail, found)

    score = min(sum(points for points, _ in found), 100) #sum of points, cant be higher than 100
    if score >= 50:
        verdict = "LIKELY PHISHING"
    elif score >= 25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LIKELY SAFE"

    return {
        "from": mail["from"],
        "subject": mail["subject"],
        "score": score,
        "verdict": verdict,
        "indicators": [f"[+{points}] {reason}" for points, reason in found],
    }
#returns everything about the result in one dictionary

def summary(result):
    """Turn the result into readable text."""
    lines = [
        f"From:       {result['from']}",
        f"Subject:    {result['subject']}",
        "",
        f"Verdict:    {result['verdict']}",
        f"Risk score: {result['score']} / 100",
        "",
    ]
    if result["indicators"]:
        lines.append("Detected indicators:")
        lines += ["  " + i for i in result["indicators"]]
    else:
        lines.append("No phishing indicators found.") #an empty list counts as false
    return "\n".join(lines)

#step 6 - server for the Gmail add-on
def run_server(port=8000):
    """Gmail sends the email text here (POST), we answer with the result as JSON."""
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            text = self.rfile.read(length).decode("utf-8", errors="replace")

            result = analyze(text)
            save_history("(gmail)", result["score"], result["verdict"])

            answer = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(answer)

    print(f"Server running on port {port}. Press Ctrl+C to stop.")
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()

#main program - only runs when started from the Terminal
if __name__ == "__main__": #asks if the program was started from the terminal. if so, run, if not, skip.
    if len(sys.argv) < 2:
        print("Usage:")
        print("  python3 email_phishing_detector.py email.txt   scan an email file")
        print("  python3 email_phishing_detector.py --history   show past scans")
    elif sys.argv[1] == "--history":
        print(history_text())
    elif sys.argv[1] == "--server":
        run_server()
    else:
        path = sys.argv[1]
        with open(path, encoding="utf-8", errors="replace") as f:
            text = f.read()

        result = analyze(text)
        save_history(os.path.basename(path), result["score"], result["verdict"])
        print(summary(result))