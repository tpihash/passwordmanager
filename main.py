import tkinter as tk
from tkinter import messagebox
import hashlib
import sqlite3
import random
import string
import datetime
from datetime import timedelta
import pyotp
import qrcode
from PIL import ImageTk, Image
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64
import os


class SecureAccessSystem:
    def __init__(self):
        self.window = tk.Tk()
        self.window.title("Менеджер Паролей")
        self.window.geometry("900x650")
        self.window.configure(bg='black')
        self.window.resizable(False, False)

        self.current_user = None
        self.user_id = None
        self.user_secret = None
        self.access_level = 3
        self.master_key = None
        self.fake_mode = False

        if not os.path.exists('keys'):
            os.makedirs('keys')

        self.init_database()
        self.create_login_screen()

    def init_database(self):
        conn = sqlite3.connect('passwords.db')
        cursor = conn.cursor()

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                master_password_hash TEXT NOT NULL,
                pin_code_hash TEXT NOT NULL,
                fake_password_hash TEXT NOT NULL,
                totp_secret TEXT NOT NULL,
                encryption_salt TEXT NOT NULL,
                fake_encryption_salt TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS encrypted_passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                access_level INTEGER NOT NULL,
                is_fake_storage BOOLEAN DEFAULT 0,
                description_encrypted TEXT NOT NULL,
                password_encrypted TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS password_notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                service_name TEXT NOT NULL,
                last_changed DATE NOT NULL,
                reminder_days INTEGER DEFAULT 30,
                next_reminder DATE NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        conn.commit()
        conn.close()

    def generate_encryption_key(self, master_password, salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(master_password.encode()))
        return key

    def encrypt_data(self, data):
        if not self.master_key:
            raise Exception("Мастер-ключ не установлен")
        f = Fernet(self.master_key)
        return f.encrypt(data.encode()).decode()

    def decrypt_data(self, encrypted_data):
        if not self.master_key:
            raise Exception("Мастер-ключ не установлен")
        f = Fernet(self.master_key)
        return f.decrypt(encrypted_data.encode()).decode()

    def hash_data(self, data):
        return hashlib.sha256(data.encode()).hexdigest()

    def clear_window(self):
        for widget in self.window.winfo_children():
            widget.destroy()

    def generate_password(self, length=12):
        chars = string.ascii_letters + string.digits + string.punctuation
        return ''.join(random.choice(chars) for _ in range(length))

    def check_password_strength(self, password):
        score = 0
        if len(password) >= 8:
            score += 1
        if any(c.isupper() for c in password):
            score += 1
        if any(c.islower() for c in password):
            score += 1
        if any(c.isdigit() for c in password):
            score += 1
        if any(c in string.punctuation for c in password):
            score += 1

        if score <= 2:
            return "Слабый"
        elif score <= 4:
            return "Средний"
        else:
            return "Надежный"

    def create_login_screen(self):
        self.master_key = None
        self.fake_mode = False
        self.access_level = 3
        self.clear_window()

        frame = tk.Frame(self.window, bg='black')
        frame.pack(expand=True)

        tk.Label(
            frame,
            text="МЕНЕДЖЕР ПАРОЛЕЙ",
            font=('Arial', 28, 'bold'),
            bg='black',
            fg='white'
        ).pack(pady=20)

        tk.Label(
            frame,
            text="Google Authenticator Подключен",
            font=('Arial', 12),
            bg='black',
            fg='gray'
        ).pack(pady=5)

        tk.Label(
            frame,
            text="ЛОГИН",
            bg='black',
            fg='white'
        ).pack(pady=10)

        self.login_entry = tk.Entry(frame, width=30, font=('Arial', 13))
        self.login_entry.pack(pady=10)

        tk.Button(
            frame,
            text="ВОЙТИ",
            command=self.check_user_exists,
            width=25,
            bg='white',
            fg='black'
        ).pack(pady=10)

        tk.Button(
            frame,
            text="РЕГИСТРАЦИЯ",
            command=self.show_registration_screen,
            width=25,
            bg='gray20',
            fg='white'
        ).pack(pady=5)

    def check_user_exists(self):
        username = self.login_entry.get().strip()

        if not username:
            messagebox.showerror("Ошибка", "Введите логин")
            return

        self.current_user = username

        conn = sqlite3.connect('passwords.db')
        cursor = conn.cursor()

        cursor.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        )

        user = cursor.fetchone()
        conn.close()

        if user:
            self.show_master_password_screen()
        else:
            messagebox.showerror(
                "Ошибка",
                "Пользователь не найден"
            )

    def show_registration_screen(self):
        self.clear_window()

        frame = tk.Frame(self.window, bg='black')
        frame.pack(expand=True)

        tk.Label(
            frame,
            text="РЕГИСТРАЦИЯ",
            font=('Arial', 24, 'bold'),
            bg='black',
            fg='white'
        ).pack(pady=20)

        tk.Label(frame, text="ЛОГИН", bg='black', fg='white').pack()
        self.reg_login = tk.Entry(frame, width=30)
        self.reg_login.pack(pady=5)

        tk.Label(frame, text="НАСТОЯЩИЙ ПАРОЛЬ", bg='black', fg='white').pack()
        self.reg_master = tk.Entry(frame, width=30, show='*')
        self.reg_master.pack(pady=5)

        self.master_strength_label = tk.Label(frame, text="", bg='black', fg='gray', font=('Arial', 8))
        self.master_strength_label.pack()
        self.reg_master.bind('<KeyRelease>',
                             lambda e: self.update_strength_label(self.reg_master, self.master_strength_label))

        tk.Label(frame, text="PIN КОД", bg='black', fg='white').pack()
        self.reg_pin = tk.Entry(frame, width=30, show='*')
        self.reg_pin.pack(pady=5)

        tk.Label(frame, text="ЛОЖНЫЙ ПАРОЛЬ", bg='black', fg='white').pack()
        self.reg_fake = tk.Entry(frame, width=30, show='*')
        self.reg_fake.pack(pady=5)

        self.fake_strength_label = tk.Label(frame, text="", bg='black', fg='gray', font=('Arial', 8))
        self.fake_strength_label.pack()
        self.reg_fake.bind('<KeyRelease>',
                           lambda e: self.update_strength_label(self.reg_fake, self.fake_strength_label))

        tk.Button(
            frame,
            text="СОЗДАТЬ АККАУНТ",
            command=self.register_user,
            width=25,
            bg='white',
            fg='black'
        ).pack(pady=20)

        tk.Button(
            frame,
            text="НАЗАД",
            command=self.create_login_screen,
            width=20,
            bg='gray20',
            fg='white'
        ).pack()

    def update_strength_label(self, entry, label):
        password = entry.get()
        if password:
            strength = self.check_password_strength(password)
            label.config(text=f"Надежность: {strength}")
        else:
            label.config(text="")

    def register_user(self):
        username = self.reg_login.get()
        master = self.reg_master.get()
        pin = self.reg_pin.get()
        fake = self.reg_fake.get()

        if not all([username, master, pin, fake]):
            messagebox.showerror("Ошибка", "Заполните все поля")
            return

        if master == fake:
            messagebox.showerror("Ошибка", "Настоящий и ложный пароли не должны совпадать!")
            return

        real_salt = os.urandom(16)
        fake_salt = os.urandom(16)

        real_salt_encoded = base64.b64encode(real_salt).decode()
        fake_salt_encoded = base64.b64encode(fake_salt).decode()

        secret = pyotp.random_base32()

        conn = sqlite3.connect('passwords.db')
        cursor = conn.cursor()

        try:
            cursor.execute(
                '''
                INSERT INTO users (
                    username,
                    master_password_hash,
                    pin_code_hash,
                    fake_password_hash,
                    totp_secret,
                    encryption_salt,
                    fake_encryption_salt
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ''',
                (
                    username,
                    self.hash_data(master),
                    self.hash_data(pin),
                    self.hash_data(fake),
                    secret,
                    real_salt_encoded,
                    fake_salt_encoded
                )
            )

            conn.commit()
            self.current_user = username

            self.show_qr_code(secret)

        except sqlite3.IntegrityError:
            messagebox.showerror(
                "Ошибка",
                "Пользователь уже существует"
            )

        finally:
            conn.close()

    def show_qr_code(self, secret):
        qr_window = tk.Toplevel(self.window)
        qr_window.title("Google Authenticator")
        qr_window.geometry("400x500")
        qr_window.configure(bg='black')

        tk.Label(
            qr_window,
            text="GOOGLE AUTHENTICATOR",
            font=('Arial', 18, 'bold'),
            bg='black',
            fg='white'
        ).pack(pady=15)

        totp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
            name=self.current_user,
            issuer_name="PasswordManager"
        )

        qr = qrcode.make(totp_uri)
        qr.save("temp_qr.png")

        img = Image.open("temp_qr.png")
        img = img.resize((280, 280))
        photo = ImageTk.PhotoImage(img)

        label = tk.Label(qr_window, image=photo, bg='black')
        label.image = photo
        label.pack(pady=10)

        tk.Label(
            qr_window,
            text="Отсканируйте QR код в Google Authenticator",
            bg='black',
            fg='white'
        ).pack(pady=10)

        tk.Button(
            qr_window,
            text="ГОТОВО",
            command=lambda: [
                qr_window.destroy(),
                self.create_login_screen()
            ],
            width=20,
            bg='white',
            fg='black'
        ).pack(pady=15)

    def show_master_password_screen(self):
        self.clear_window()

        frame = tk.Frame(self.window, bg='black')
        frame.pack(expand=True)

        tk.Label(
            frame,
            text="ВВЕДИТЕ ПАРОЛЬ",
            font=('Arial', 22, 'bold'),
            bg='black',
            fg='white'
        ).pack(pady=20)

        self.level3_entry = tk.Entry(
            frame,
            width=30,
            font=('Arial', 14),
            show='*'
        )
        self.level3_entry.pack(pady=10)

        def go_back():
            self.create_login_screen()

        tk.Button(
            frame,
            text="ПОДТВЕРДИТЬ",
            command=self.check_master_or_fake_password,
            width=25,
            bg='white',
            fg='black'
        ).pack(pady=20)

        tk.Button(
            frame,
            text="НАЗАД",
            command=go_back,
            width=25,
            bg='gray20',
            fg='white'
        ).pack(pady=5)

    def check_master_or_fake_password(self):
        entered_password = self.level3_entry.get()

        conn = sqlite3.connect('passwords.db')
        cursor = conn.cursor()

        cursor.execute(
            '''
            SELECT id, totp_secret, encryption_salt, fake_encryption_salt, 
                   master_password_hash, fake_password_hash
            FROM users
            WHERE username = ?
            ''',
            (self.current_user,)
        )

        user = cursor.fetchone()
        conn.close()

        if not user:
            messagebox.showerror("Ошибка", "Пользователь не найден")
            return

        user_id, totp_secret, real_salt_enc, fake_salt_enc, real_hash, fake_hash = user

        entered_hash = self.hash_data(entered_password)

        if entered_hash == real_hash:
            self.user_id = user_id
            self.user_secret = totp_secret
            real_salt = base64.b64decode(real_salt_enc)
            self.master_key = self.generate_encryption_key(entered_password, real_salt)
            self.fake_mode = False
            self.access_level = 3
            self.show_main_menu()

        elif entered_hash == fake_hash:
            self.user_id = user_id
            self.user_secret = totp_secret
            fake_salt = base64.b64decode(fake_salt_enc)
            self.master_key = self.generate_encryption_key(entered_password, fake_salt)
            self.fake_mode = True
            self.access_level = 3
            self.show_main_menu()

        else:
            messagebox.showerror("Ошибка", "Неверный пароль")

    def unlock_level_2(self):
        self.clear_window()

        frame = tk.Frame(self.window, bg='black')
        frame.pack(expand=True)

        tk.Label(frame, text="ВВЕДИТЕ PIN КОД",
                 bg='black', fg='white', font=('Arial', 16)).pack(pady=20)

        pin_entry = tk.Entry(frame, show='*', font=('Arial', 14))
        pin_entry.pack(pady=10)

        def check_pin():
            conn = sqlite3.connect('passwords.db')
            cursor = conn.cursor()

            cursor.execute("""
                SELECT pin_code_hash FROM users WHERE username = ?
            """, (self.current_user,))

            real_pin = cursor.fetchone()[0]
            conn.close()

            if self.hash_data(pin_entry.get()) == real_pin:
                self.access_level = 2
                self.show_main_menu()
            else:
                messagebox.showerror("Ошибка", "Неверный PIN")

        def go_back():
            self.show_main_menu()

        tk.Button(frame, text="ПОДТВЕРДИТЬ", command=check_pin,
                  bg='white', fg='black').pack(pady=10)

        tk.Button(frame, text="НАЗАД", command=go_back,
                  bg='gray20', fg='white').pack(pady=5)

    def unlock_level_1(self):
        self.clear_window()

        frame = tk.Frame(self.window, bg='black')
        frame.pack(expand=True)

        tk.Label(frame, text="GOOGLE AUTHENTICATOR",
                 bg='black', fg='white', font=('Arial', 16)).pack(pady=20)

        code_entry = tk.Entry(frame, font=('Arial', 14))
        code_entry.pack(pady=10)

        def check_code():
            totp = pyotp.TOTP(self.user_secret)

            if totp.verify(code_entry.get()):
                self.access_level = 1
                self.show_main_menu()
            else:
                messagebox.showerror("Ошибка", "Неверный код")

        def go_back():
            self.show_main_menu()

        tk.Button(frame, text="ПОДТВЕРДИТЬ", command=check_code,
                  bg='white', fg='black').pack(pady=10)

        tk.Button(frame, text="НАЗАД", command=go_back,
                  bg='gray20', fg='white').pack(pady=5)

    def load_passwords_from_db(self):
        passwords = []

        conn = sqlite3.connect('passwords.db')
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, description_encrypted, password_encrypted, created_at
            FROM encrypted_passwords
            WHERE user_id = ? AND access_level = ? AND is_fake_storage = ?
            ORDER BY created_at DESC
        """, (self.user_id, self.access_level, 1 if self.fake_mode else 0))

        encrypted_records = cursor.fetchall()
        conn.close()

        for record_id, desc_enc, pass_enc, created in encrypted_records:
            try:
                description = self.decrypt_data(desc_enc)
                password = self.decrypt_data(pass_enc)
                passwords.append({
                    'id': record_id,
                    'description': description,
                    'password': password,
                    'created': created
                })
            except Exception as e:
                print(f"Ошибка расшифровки: {e}")

        return passwords

    def copy_password_to_clipboard(self, password, description):
        self.window.clipboard_clear()
        self.window.clipboard_append(password)
        messagebox.showinfo("Успех", f"Пароль для '{description}' скопирован в буфер обмена")

    def show_main_menu(self):
        self.clear_window()

        passwords = self.load_passwords_from_db()

        top = tk.Frame(self.window, bg='black')
        top.pack(fill='x', pady=10)

        tk.Label(
            top,
            text=f"Пользователь: {self.current_user}",
            bg='black',
            fg='white',
            font=('Arial', 12)
        ).pack()

        tk.Label(
            top,
            text=f"ТЕКУЩИЙ УРОВЕНЬ: {self.access_level}",
            bg='black',
            fg='white',
            font=('Arial', 14, 'bold')
        ).pack()

        if self.access_level < 3:
            tk.Button(
                top,
                text="Вернуться на УРОВЕНЬ 3 (Главный пароль)",
                command=self.return_to_level_3,
                bg='orange',
                fg='black',
                font=('Arial', 10, 'bold')
            ).pack(pady=5)

        level_frame = tk.Frame(self.window, bg='black')
        level_frame.pack(pady=10)

        tk.Label(level_frame,
                 text="РАЗБЛОКИРОВКА ДОСТУПОВ",
                 bg='black', fg='white',
                 font=('Arial', 12, 'bold')).pack(pady=5)

        if self.access_level > 2:
            tk.Button(
                level_frame,
                text="Разблокировать УРОВЕНЬ 2 (PIN)",
                command=self.unlock_level_2,
                bg='white', fg='black',
                width=35
            ).pack(pady=3)
        else:
            tk.Button(
                level_frame,
                text="УРОВЕНЬ 2 (PIN) РАЗБЛОКИРОВАН",
                state='disabled',
                bg='gray', fg='white',
                width=35
            ).pack(pady=3)

        if self.access_level > 1:
            tk.Button(
                level_frame,
                text="Разблокировать УРОВЕНЬ 1 (2FA)",
                command=self.unlock_level_1,
                bg='white', fg='black',
                width=35
            ).pack(pady=3)
        else:
            tk.Button(
                level_frame,
                text="УРОВЕНЬ 1 (2FA) РАЗБЛОКИРОВАН",
                state='disabled',
                bg='gray', fg='white',
                width=35
            ).pack(pady=3)

        frame = tk.Frame(self.window, bg='gray20')
        frame.pack(expand=True, fill='both', padx=20, pady=20)

        storage_title = "ХРАНИЛИЩЕ ПАРОЛЕЙ"
        if self.fake_mode:
            storage_title = "ХРАНИЛИЩЕ ПАРОЛЕЙ"

        tk.Label(frame,
                 text=storage_title,
                 font=('Arial', 20, 'bold'),
                 bg='gray20',
                 fg='white').pack(pady=10)

        canvas = tk.Canvas(frame, bg='gray30', highlightthickness=0)
        scrollbar = tk.Scrollbar(frame, orient="vertical", command=canvas.yview)
        scrollable_frame = tk.Frame(canvas, bg='gray30')

        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )

        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        for item in passwords:
            box = tk.Frame(scrollable_frame, bg='white', relief='solid', bd=1)
            box.pack(fill='x', padx=5, pady=5)

            tk.Label(box, text=item['description'],
                     bg='white', fg='black',
                     font=('Arial', 10, 'bold')).pack(anchor='w', padx=5, pady=2)

            password_frame = tk.Frame(box, bg='white')
            password_frame.pack(fill='x', padx=5, pady=2)

            password_label = tk.Label(password_frame, text='*' * len(item['password']),
                                      bg='white', fg='black', font=('Arial', 10))
            password_label.pack(side='left')

            copy_btn = tk.Button(password_frame, text="📋 Копировать",
                                 command=lambda p=item['password'], d=item['description']:
                                 self.copy_password_to_clipboard(p, d),
                                 bg='lightblue', fg='black', font=('Arial', 8),
                                 cursor='hand2')
            copy_btn.pack(side='left', padx=10)

            show_hide_btn = tk.Button(password_frame, text="👁 Показать",
                                      command=lambda l=password_label, p=item['password'], btn=None:
                                      self.toggle_password_visibility(l, p),
                                      bg='lightgray', fg='black', font=('Arial', 8),
                                      cursor='hand2')
            show_hide_btn.pack(side='left', padx=5)

            tk.Label(box, text=f"Создан: {item['created']}",
                     bg='white', fg='gray', font=('Arial', 8)).pack(anchor='w', padx=5, pady=2)

        if not passwords:
            tk.Label(scrollable_frame, text="Нет сохраненных паролей",
                     bg='gray30', fg='white', font=('Arial', 12)).pack(pady=20)

        canvas.pack(side="left", fill="both", expand=True, padx=5, pady=5)
        scrollbar.pack(side="right", fill="y")

        add_frame = tk.Frame(frame, bg='gray20')
        add_frame.pack(pady=10, fill='x')

        tk.Label(add_frame, text="Сервис:", bg='gray20', fg='white').pack(side='left', padx=5)
        desc_entry = tk.Entry(add_frame, width=20)
        desc_entry.pack(side='left', padx=5)

        tk.Label(add_frame, text="Пароль:", bg='gray20', fg='white').pack(side='left', padx=5)
        pass_entry = tk.Entry(add_frame, width=20)
        pass_entry.pack(side='left', padx=5)

        def add_password():
            if desc_entry.get() and pass_entry.get():
                try:
                    encrypted_desc = self.encrypt_data(desc_entry.get())
                    encrypted_pass = self.encrypt_data(pass_entry.get())

                    conn = sqlite3.connect('passwords.db')
                    cursor = conn.cursor()

                    cursor.execute("""
                        INSERT INTO encrypted_passwords 
                        (user_id, access_level, is_fake_storage, description_encrypted, password_encrypted)
                        VALUES (?, ?, ?, ?, ?)
                    """, (self.user_id, self.access_level, 1 if self.fake_mode else 0,
                          encrypted_desc, encrypted_pass))

                    conn.commit()
                    conn.close()

                    desc_entry.delete(0, tk.END)
                    pass_entry.delete(0, tk.END)

                    self.show_main_menu()
                except Exception as e:
                    messagebox.showerror("Ошибка", f"Не удалось сохранить пароль: {str(e)}")

        tk.Button(add_frame, text="СОХРАНИТЬ",
                  command=add_password,
                  bg='white', fg='black').pack(side='left', padx=5)

        button_frame = tk.Frame(frame, bg='gray20')
        button_frame.pack(pady=10)

        tk.Button(button_frame, text="ГЕНЕРАТОР",
                  command=self.show_password_generator,
                  bg='white', fg='black').pack(side='left', padx=5)

        tk.Button(button_frame, text="КАЛЕНДАРЬ",
                  command=self.show_notification_calendar,
                  bg='white', fg='black').pack(side='left', padx=5)

        tk.Button(button_frame, text="ВЫЙТИ",
                  command=self.create_login_screen,
                  bg='gray10', fg='white').pack(side='left', padx=5)

    def toggle_password_visibility(self, label, password):
        if label.cget('text') == '*' * len(password):
            label.config(text=password)
            label.master.winfo_children()[1].config(text="🙈 Скрыть")
        else:
            label.config(text='*' * len(password))
            label.master.winfo_children()[1].config(text="👁 Показать")

    def return_to_level_3(self):
        self.access_level = 3
        self.show_main_menu()

    def show_notification_calendar(self):
        window = tk.Toplevel(self.window)
        window.title("Календарь уведомлений")
        window.geometry("500x500")
        window.configure(bg='black')

        tk.Label(
            window,
            text="КАЛЕНДАРЬ УВЕДОМЛЕНИЙ",
            font=('Arial', 18, 'bold'),
            bg='black',
            fg='white'
        ).pack(pady=15)

        tk.Label(window, text="Название сервиса:", bg='black', fg='white').pack()
        service_entry = tk.Entry(window, width=25)
        service_entry.pack(pady=5)

        tk.Label(window, text="Дней до напоминания:", bg='black', fg='white').pack()
        days_entry = tk.Entry(window, width=25)
        days_entry.insert(0, '30')
        days_entry.pack(pady=5)

        list_frame = tk.Frame(window, bg='gray20')
        list_frame.pack(fill='both', expand=True, padx=10, pady=10)

        def show_reminders():
            for widget in list_frame.winfo_children():
                widget.destroy()

            conn = sqlite3.connect('passwords.db')
            cursor = conn.cursor()

            cursor.execute(
                '''
                SELECT service_name, next_reminder
                FROM password_notifications
                WHERE user_id = ?
                ''',
                (self.user_id,)
            )

            reminders = cursor.fetchall()
            conn.close()

            if not reminders:
                tk.Label(list_frame, text="Нет активных напоминаний",
                         bg='gray20', fg='white').pack()
            else:
                for service, date in reminders:
                    tk.Label(
                        list_frame,
                        text=f"{service} -> {date}",
                        bg='gray20',
                        fg='white'
                    ).pack(anchor='w', padx=5, pady=2)

        def add_reminder():
            service = service_entry.get()

            try:
                days = int(days_entry.get())
            except:
                messagebox.showerror("Ошибка", "Введите число")
                return

            today = datetime.date.today()
            next_date = today + timedelta(days=days)

            conn = sqlite3.connect('passwords.db')
            cursor = conn.cursor()

            cursor.execute(
                '''
                INSERT INTO password_notifications (
                    user_id,
                    service_name,
                    last_changed,
                    reminder_days,
                    next_reminder
                )
                VALUES (?, ?, ?, ?, ?)
                ''',
                (
                    self.user_id,
                    service,
                    today,
                    days,
                    next_date
                )
            )

            conn.commit()
            conn.close()

            service_entry.delete(0, tk.END)
            show_reminders()

        tk.Button(
            window,
            text="ДОБАВИТЬ НАПОМИНАНИЕ",
            command=add_reminder,
            width=25,
            bg='white',
            fg='black'
        ).pack(pady=10)

        show_reminders()

    def show_password_generator(self):
        window = tk.Toplevel(self.window)
        window.title("Генератор паролей")
        window.geometry("450x350")
        window.configure(bg='black')

        tk.Label(
            window,
            text="ГЕНЕРАТОР ПАРОЛЕЙ",
            font=('Arial', 18, 'bold'),
            bg='black',
            fg='white'
        ).pack(pady=15)

        tk.Label(window, text="Длина пароля:", bg='black', fg='white').pack()
        length_var = tk.IntVar(value=12)

        tk.Spinbox(
            window,
            from_=4,
            to=32,
            textvariable=length_var,
            width=10,
            font=('Arial', 12)
        ).pack(pady=10)

        result = tk.Entry(window, width=30, font=('Arial', 12))
        result.pack(pady=15)

        strength_label = tk.Label(
            window,
            text="",
            bg='black',
            fg='white',
            font=('Arial', 12)
        )
        strength_label.pack()

        def generate():
            password = self.generate_password(length_var.get())
            result.delete(0, tk.END)
            result.insert(0, password)
            strength_label.config(
                text=f"Надежность: {self.check_password_strength(password)}"
            )

        tk.Button(
            window,
            text="СГЕНЕРИРОВАТЬ",
            command=generate,
            width=20,
            bg='white',
            fg='black'
        ).pack(pady=10)

        def copy():
            self.window.clipboard_clear()
            self.window.clipboard_append(result.get())
            messagebox.showinfo(
                "Успех",
                "Пароль скопирован в буфер обмена"
            )

        tk.Button(
            window,
            text="КОПИРОВАТЬ",
            command=copy,
            width=20,
            bg='white',
            fg='black'
        ).pack(pady=5)

        generate()

    def run(self):
        self.window.mainloop()


if __name__ == '__main__':
    app = SecureAccessSystem()
    app.run()