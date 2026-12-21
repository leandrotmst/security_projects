import math
import secrets
import string


def validate_password(password: str) -> dict:
    """Evaluate password strength, charset entropy (bits), and actionable feedback."""
    feedback: list[str] = []

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in string.punctuation for c in password)

    if len(password) < 8:
        feedback.append("Use at least 8 characters (12+ recommended).")
    if not has_lower:
        feedback.append("Add at least one lowercase letter.")
    if not has_upper:
        feedback.append("Add at least one uppercase letter.")
    if not has_digit:
        feedback.append("Add at least one number.")
    if not has_special:
        feedback.append("Add at least one special character.")

    pool_size = 0
    if has_lower:
        pool_size += len(string.ascii_lowercase)
    if has_upper:
        pool_size += len(string.ascii_uppercase)
    if has_digit:
        pool_size += len(string.digits)
    if has_special:
        pool_size += len(string.punctuation)

    entropy = len(password) * math.log2(pool_size) if pool_size > 0 else 0.0
    valid = len(feedback) == 0

    if not valid or entropy < 45:
        score = "WEAK"
    elif entropy < 65:
        score = "MEDIUM"
    else:
        score = "STRONG"

    if valid:
        feedback.append("Meets all minimum complexity requirements.")

    return {
        "valid": valid,
        "score": score,
        "entropy": entropy,
        "feedback": feedback,
    }


def password_validator(password: str) -> bool:
    """Return True if password meets all minimum requirements."""
    return validate_password(password)["valid"]


def generate_password(length: int = 16) -> str:
    """Generate a cryptographically secure password using `secrets`."""
    if length < 8:
        raise ValueError("Password length must be at least 8 characters.")

    alphabet = string.ascii_letters + string.digits + string.punctuation
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if password_validator(password):
            return password


def run_gui() -> None:
    """Launch the Tkinter desktop GUI."""
    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
    root.title("Password Manager")
    root.geometry("400x220")

    frame = ttk.Frame(root, padding=20)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(0, weight=1)
    frame.columnconfigure(1, weight=1)

    contents = tk.StringVar()
    status = tk.StringVar(value="Enter a password or click Generate.")

    entry = ttk.Entry(frame, textvariable=contents)
    entry.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 12))

    def on_validate():
        result = validate_password(contents.get())
        if result["valid"]:
            status.set(f"{result['score']} ({result['entropy']:.1f} bits) — Password is valid.")
        else:
            status.set(f"{result['score']} — " + " ".join(result["feedback"]))

    def on_generate():
        password = generate_password(16)
        contents.set(password)
        result = validate_password(password)
        status.set(f"Generated {result['score']} password ({result['entropy']:.1f} bits).")

    def on_clear():
        contents.set("")
        status.set("")

    ttk.Button(frame, text="Validate", command=on_validate).grid(
        row=1, column=0, sticky="ew", padx=(0, 6), pady=(0, 8)
    )
    ttk.Button(frame, text="Generate", command=on_generate).grid(
        row=1, column=1, sticky="ew", padx=(6, 0), pady=(0, 8)
    )
    ttk.Button(frame, text="Clear", command=on_clear).grid(
        row=2, column=0, sticky="ew", padx=(0, 6)
    )
    ttk.Button(frame, text="Quit", command=root.destroy).grid(
        row=2, column=1, sticky="ew", padx=(6, 0)
    )
    ttk.Label(frame, textvariable=status, wraplength=360).grid(
        row=3, column=0, columnspan=2, pady=(12, 0)
    )

    root.mainloop()


if __name__ == "__main__":
    run_gui()
