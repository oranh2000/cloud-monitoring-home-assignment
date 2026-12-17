# ui.py - a simple window for the phishing detector
import os
import tkinter as tk
from tkinter import filedialog, scrolledtext

from email_phishing_detector import analyze, summary, save_history, history_text

COLORS = {"LIKELY PHISHING": "red", "SUSPICIOUS": "orange", "LIKELY SAFE": "green"}


def show(text, title="", color="gray"):
    """Put a title in the big label and text in the text box."""
    verdict_label.config(text=title, fg=color)
    output.delete("1.0", tk.END)
    output.insert(tk.END, text)


def upload_email():
    """Runs when the Upload button is clicked."""
    path = filedialog.askopenfilename(filetypes=[("Email files", "*.txt *.eml"), ("All files", "*.*")])
    if not path:
        return  # the user pressed Cancel

    with open(path, encoding="utf-8", errors="replace") as f:
        result = analyze(f.read())
    save_history(os.path.basename(path), result["score"], result["verdict"])

    show(summary(result), f"{result['verdict']}  ({result['score']}/100)", COLORS[result["verdict"]])


def show_history():
    """Runs when the History button is clicked."""
    show(history_text(), "History of scans")


# ---- build the window ----
window = tk.Tk()
window.title("Email Phishing Detector")
window.geometry("760x480")

buttons = tk.Frame(window)
buttons.pack(pady=10)
tk.Button(buttons, text="Upload email file", command=upload_email).pack(side=tk.LEFT, padx=5)
tk.Button(buttons, text="Show history", command=show_history).pack(side=tk.LEFT, padx=5)

verdict_label = tk.Label(window, text="Upload an email to scan it", font=("Arial", 18, "bold"))
verdict_label.pack()

output = scrolledtext.ScrolledText(window, font=("Courier", 12), wrap=tk.WORD)
output.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

window.mainloop()