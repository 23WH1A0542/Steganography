import tkinter as tk
from tkinter import messagebox, filedialog, ttk
from PIL import Image, ImageTk, ImageDraw
import os
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.application import MIMEApplication
import threading
from cryptography.fernet import Fernet, InvalidToken
import re
import webbrowser
import tempfile
import wave
import struct
import array
import zipfile
import io
import json

# ---------- Utility Functions ----------

def validate_email(email):
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def send_email(sender_email, sender_password, receiver_email, subject, message, attachment_path,
               smtp_server="smtp.gmail.com", smtp_port=587):
    """Send an email with an attachment. Returns (success: bool, message: str)."""
    try:
        if not validate_email(sender_email):
            return False, "Invalid sender email address"
        if not validate_email(receiver_email):
            return False, "Invalid receiver email address"

        msg = MIMEMultipart()
        msg['From'] = sender_email
        msg['To'] = receiver_email
        msg['Subject'] = subject

        msg.attach(MIMEText(message, 'plain'))

        with open(attachment_path, "rb") as f:
            part = MIMEApplication(f.read(), Name=os.path.basename(attachment_path))
            part['Content-Disposition'] = f'attachment; filename="{os.path.basename(attachment_path)}"'
            msg.attach(part)

        server = smtplib.SMTP(smtp_server, smtp_port, timeout=30)
        server.ehlo()
        server.starttls()
        server.login(sender_email, sender_password)
        server.send_message(msg)
        server.quit()

        return True, "Email sent successfully!"
    except smtplib.SMTPRecipientsRefused:
        return False, "Recipient refused. Check receiver email address."
    except smtplib.SMTPAuthenticationError:
        return False, "Authentication failed. For Gmail use an App Password (if 2FA enabled)."
    except Exception as e:
        return False, f"Error sending email: {str(e)}"

# ---------- Steganography helpers ----------

def _bytes_to_bitstring(b: bytes) -> str:
    return ''.join(format(byte, '08b') for byte in b)

def _bitstring_to_bytes(s: str) -> bytes:
    # pad to full bytes
    if len(s) % 8 != 0:
        s = s + '0' * (8 - (len(s) % 8))
    return bytes(int(s[i:i+8], 2) for i in range(0, len(s), 8))

# ---------- Image Steganography ----------

def embed_bytes_into_image(image_path: str, data: bytes, output_path: str = 'encoded_image.png'):
    img = Image.open(image_path)
    img = img.convert('RGB')
    width, height = img.size
    pixels = list(img.getdata())

    # Prepare header: 32-bit length
    data_len = len(data)
    header = format(data_len, '032b')  # supports up to ~4GB
    data_bits = header + _bytes_to_bitstring(data)

    max_capacity = width * height * 3  # number of bits we can hide
    if len(data_bits) > max_capacity:
        raise ValueError(f"Data too large to hide. Need {len(data_bits)} bits but only {max_capacity} available.")

    new_pixels = []
    bit_idx = 0
    for (r, g, b) in pixels:
        r_bin = list(format(r, '08b'))
        g_bin = list(format(g, '08b'))
        b_bin = list(format(b, '08b'))

        if bit_idx < len(data_bits):
            r_bin[-1] = data_bits[bit_idx]
            bit_idx += 1
        if bit_idx < len(data_bits):
            g_bin[-1] = data_bits[bit_idx]
            bit_idx += 1
        if bit_idx < len(data_bits):
            b_bin[-1] = data_bits[bit_idx]
            bit_idx += 1

        new_pixels.append((int(''.join(r_bin), 2), int(''.join(g_bin), 2), int(''.join(b_bin), 2)))

    encoded_image = Image.new('RGB', (width, height))
    encoded_image.putdata(new_pixels)
    encoded_image.save(output_path, 'PNG')
    return output_path

def extract_bytes_from_image(image_path: str) -> bytes:
    img = Image.open(image_path)
    img = img.convert('RGB')
    pixels = list(img.getdata())

    bits = []
    for (r, g, b) in pixels:
        bits.append(format(r, '08b')[-1])
        bits.append(format(g, '08b')[-1])
        bits.append(format(b, '08b')[-1])

    bitstring = ''.join(bits)

    # First 32 bits is the length header
    header = bitstring[:32]
    data_len = int(header, 2)
    data_bits_needed = data_len * 8
    data_bits = bitstring[32:32 + data_bits_needed]

    data = _bitstring_to_bytes(data_bits)
    return data

# ---------- Audio Steganography ----------

def embed_bytes_into_audio(audio_path: str, data: bytes, output_path: str = 'encoded_audio.wav'):
    try:
        with wave.open(audio_path, 'rb') as audio_file:
            params = audio_file.getparams()
            frames = audio_file.readframes(params.nframes)
        
        # Convert to array of samples (for 16-bit audio)
        if params.sampwidth == 2:
            samples = array.array('h', frames)
        else:
            # For 8-bit audio or other formats
            samples = array.array('B', frames)
        
        # Prepare data with header
        data_len = len(data)
        header = format(data_len, '032b')
        data_bits = header + _bytes_to_bitstring(data)
        
        # Check capacity
        if len(data_bits) > len(samples):
            raise ValueError(f"Data too large for audio. Need {len(data_bits)} bits, capacity: {len(samples)}")
        
        # Embed data using LSB
        for i in range(len(data_bits)):
            if i < len(samples):
                # Modify LSB of sample
                if data_bits[i] == '1':
                    samples[i] = samples[i] | 1
                else:
                    samples[i] = samples[i] & ~1
        
        # Save modified audio
        with wave.open(output_path, 'wb') as out_file:
            out_file.setparams(params)
            if params.sampwidth == 2:
                out_file.writeframes(samples.tobytes())
            else:
                out_file.writeframes(samples.tobytes())
        
        return output_path
        
    except Exception as e:
        # If it's not a WAV file or there's an error, show message
        raise ValueError(f"Audio file must be in WAV format. Error: {str(e)}")

def extract_bytes_from_audio(audio_path: str) -> bytes:
    try:
        with wave.open(audio_path, 'rb') as audio_file:
            params = audio_file.getparams()
            frames = audio_file.readframes(audio_file.getnframes())
        
        # Convert to array of samples
        if params.sampwidth == 2:
            samples = array.array('h', frames)
        else:
            samples = array.array('B', frames)
        
        # Extract bits from LSBs
        bits = []
        for sample in samples:
            bits.append(str(sample & 1))
        
        bitstring = ''.join(bits)
        
        # Extract header and data
        header = bitstring[:32]
        data_len = int(header, 2)
        data_bits_needed = data_len * 8
        data_bits = bitstring[32:32 + data_bits_needed]
        
        data = _bitstring_to_bytes(data_bits)
        return data
        
    except Exception as e:
        raise ValueError(f"Error processing audio file: {str(e)}")

# ---------- GIF Steganography ----------

def embed_bytes_into_gif(gif_path: str, data: bytes, output_path: str = 'encoded_gif.zip'):
    """
    GIF steganography:
    1. Extract frames from GIF using PIL
    2. Hide data in one of the frames
    3. Store all frames in a ZIP file with metadata
    """
    try:
        # Try to open as GIF
        try:
            img = Image.open(gif_path)
            frames = []
            frame_count = 0
            
            # Extract all frames
            while True:
                try:
                    frame = img.copy()
                    frames.append(frame)
                    img.seek(img.tell() + 1)
                    frame_count += 1
                except EOFError:
                    break
                    
            if frame_count == 0:
                # Single frame image
                frames = [Image.open(gif_path)]
                frame_count = 1
                
        except Exception as e:
            # If not a multi-frame GIF, treat as single frame
            frames = [Image.open(gif_path)]
            frame_count = 1
        
        if frame_count == 0:
            raise ValueError("No frames found in the GIF file")
        
        # Prepare data with header
        data_len = len(data)
        header = format(data_len, '032b')
        data_bits = header + _bytes_to_bitstring(data)
        
        # Choose a frame to embed data (use the first frame)
        embed_frame_index = 0
        embed_frame = frames[embed_frame_index].convert('RGB')
        width, height = embed_frame.size
        
        max_capacity = width * height * 3
        if len(data_bits) > max_capacity:
            raise ValueError(f"Data too large for GIF frame. Need {len(data_bits)} bits but only {max_capacity} available.")
        
        # Embed data in the chosen frame
        pixels = list(embed_frame.getdata())
        new_pixels = []
        bit_idx = 0
        
        for (r, g, b) in pixels:
            r_bin = list(format(r, '08b'))
            g_bin = list(format(g, '08b'))
            b_bin = list(format(b, '08b'))

            if bit_idx < len(data_bits):
                r_bin[-1] = data_bits[bit_idx]
                bit_idx += 1
            if bit_idx < len(data_bits):
                g_bin[-1] = data_bits[bit_idx]
                bit_idx += 1
            if bit_idx < len(data_bits):
                b_bin[-1] = data_bits[bit_idx]
                bit_idx += 1

            new_pixels.append((int(''.join(r_bin), 2), int(''.join(g_bin), 2), int(''.join(b_bin), 2)))
        
        # Replace the frame with encoded frame
        encoded_frame = Image.new('RGB', (width, height))
        encoded_frame.putdata(new_pixels)
        frames[embed_frame_index] = encoded_frame
        
        # Save all frames as PNG in a ZIP file
        with zipfile.ZipFile(output_path, 'w') as zipf:
            # Save metadata
            metadata = {
                'frame_count': len(frames),
                'embed_frame_index': embed_frame_index,
                'original_format': os.path.splitext(gif_path)[1].lower(),
                'width': width,
                'height': height
            }
            zipf.writestr('metadata.json', json.dumps(metadata))
            
            # Save each frame
            for i, frame in enumerate(frames):
                img_bytes = io.BytesIO()
                frame.save(img_bytes, format='PNG')
                zipf.writestr(f'frame_{i:04d}.png', img_bytes.getvalue())
        
        return output_path
        
    except Exception as e:
        raise ValueError(f"GIF processing error: {str(e)}")

def extract_bytes_from_gif(gif_path: str) -> bytes:
    """
    Extract data from GIF ZIP file
    """
    try:
        with zipfile.ZipFile(gif_path, 'r') as zipf:
            # Read metadata
            metadata_str = zipf.read('metadata.json').decode('utf-8')
            metadata = json.loads(metadata_str)
            
            embed_frame_index = metadata['embed_frame_index']
            
            # Read the encoded frame
            frame_data = zipf.read(f'frame_{embed_frame_index:04d}.png')
            frame = Image.open(io.BytesIO(frame_data))
            frame = frame.convert('RGB')
            
            # Extract data from the frame
            pixels = list(frame.getdata())
            bits = []
            for (r, g, b) in pixels:
                bits.append(format(r, '08b')[-1])
                bits.append(format(g, '08b')[-1])
                bits.append(format(b, '08b')[-1])
            
            bitstring = ''.join(bits)
            
            # Extract header and data
            header = bitstring[:32]
            data_len = int(header, 2)
            data_bits_needed = data_len * 8
            data_bits = bitstring[32:32 + data_bits_needed]
            
            data = _bitstring_to_bytes(data_bits)
            return data
            
    except Exception as e:
        raise ValueError(f"GIF extraction error: {str(e)}")

def is_gif_file_supported(file_path):
    """Check if the GIF file format is supported by PIL"""
    supported_formats = ['.gif', '.mpo', '.png', '.jpg', '.jpeg', '.bmp', '.tiff']
    file_ext = os.path.splitext(file_path)[1].lower()
    return file_ext in supported_formats

# ---------- GUI: Hide Text ----------

def hide_text():
    hide_window = tk.Toplevel(root)
    hide_window.title("Hide Text in Media")
    hide_window.geometry("800x750")
    hide_window.configure(bg="#2c3e50")
    hide_window.resizable(True, True)
    hide_window.transient(root)
    hide_window.grab_set()
    
    # Make window responsive
    hide_window.grid_columnconfigure(0, weight=1)
    hide_window.grid_rowconfigure(0, weight=1)

    main_container = tk.Frame(hide_window, bg="#2c3e50")
    main_container.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
    main_container.grid_columnconfigure(0, weight=1)

    tk.Label(main_container, text="Hide Text in Media", font=("Arial", 22, "bold"), 
             fg="#ecf0f1", bg="#2c3e50").grid(row=0, column=0, pady=(0, 20), sticky="w")

    # Media type selection
    media_frame = tk.Frame(main_container, bg="#2c3e50")
    media_frame.grid(row=1, column=0, sticky="ew", pady=(0, 15))
    media_frame.grid_columnconfigure(0, weight=1)
    
    tk.Label(media_frame, text="Media Type:", font=("Arial", 12, "bold"), 
             fg="#ecf0f1", bg="#2c3e50").grid(row=0, column=0, sticky="w")
    
    media_type = tk.StringVar(value="image")
    
    type_frame = tk.Frame(media_frame, bg="#2c3e50")
    type_frame.grid(row=1, column=0, sticky="w", pady=8)
    
    tk.Radiobutton(type_frame, text="Image", variable=media_type, value="image", 
                  font=("Arial", 11), bg="#2c3e50", fg="#ecf0f1", selectcolor="#34495e").pack(side='left', padx=15)
    tk.Radiobutton(type_frame, text="Audio (WAV only)", variable=media_type, value="audio", 
                  font=("Arial", 11), bg="#2c3e50", fg="#ecf0f1", selectcolor="#34495e").pack(side='left', padx=15)
    tk.Radiobutton(type_frame, text="GIF (Animated)", variable=media_type, value="gif", 
                  font=("Arial", 11), bg="#2c3e50", fg="#ecf0f1", selectcolor="#34495e").pack(side='left', padx=15)

    # File selection
    file_frame = tk.Frame(main_container, bg="#2c3e50")
    file_frame.grid(row=2, column=0, sticky="ew", pady=(0, 15))
    file_frame.grid_columnconfigure(0, weight=1)
    
    tk.Label(file_frame, text="Media File:", font=("Arial", 12, "bold"), 
             fg="#ecf0f1", bg="#2c3e50").grid(row=0, column=0, sticky="w")
    
    path_entry_frame = tk.Frame(file_frame, bg="#2c3e50")
    path_entry_frame.grid(row=1, column=0, sticky="ew", pady=8)
    path_entry_frame.grid_columnconfigure(0, weight=1)
    
    path_entry = tk.Entry(path_entry_frame, font=("Arial", 11), bg="#34495e", fg="#ecf0f1")
    path_entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))

    def browse_file():
        media_type_val = media_type.get()
        filetypes = [("All files", "*.*")]
            
        p = filedialog.askopenfilename(
            title=f"Select a {media_type_val.upper()} file",
            filetypes=filetypes
        )
        if p:
            path_entry.delete(0, tk.END)
            path_entry.insert(0, p)

    tk.Button(path_entry_frame, text="Browse", font=("Arial", 11, "bold"), 
              command=browse_file, bg="#3498db", fg='white', width=10).grid(row=0, column=1)

    # Message input
    msg_frame = tk.Frame(main_container, bg="#2c3e50")
    msg_frame.grid(row=3, column=0, sticky="ew", pady=(0, 15))
    msg_frame.grid_columnconfigure(0, weight=1)
    
    tk.Label(msg_frame, text="Secret Message:", font=("Arial", 12, "bold"), 
             fg="#ecf0f1", bg="#2c3e50").grid(row=0, column=0, sticky="w")
    
    msg_entry = tk.Text(msg_frame, height=8, font=("Arial", 11), bg="#34495e", fg="#ecf0f1")
    msg_entry.grid(row=1, column=0, sticky="ew", pady=8)

    # Email section
    email_frame = tk.Frame(main_container, bg="#2c3e50")
    email_frame.grid(row=4, column=0, sticky="ew", pady=(0, 15))
    email_frame.grid_columnconfigure(0, weight=1)
    
    tk.Label(email_frame, text="Email Settings (Optional):", font=("Arial", 12, "bold"), 
             fg="#ecf0f1", bg="#2c3e50").grid(row=0, column=0, sticky="w", pady=(0, 8))

    # Email fields container
    email_fields_frame = tk.Frame(email_frame, bg="#2c3e50")
    email_fields_frame.grid(row=1, column=0, sticky="ew")
    email_fields_frame.grid_columnconfigure(1, weight=1)

    tk.Label(email_fields_frame, text="Sender Email:", font=("Arial", 10), 
             fg="#ecf0f1", bg="#2c3e50").grid(row=0, column=0, sticky="w", pady=4)
    sender_entry = tk.Entry(email_fields_frame, font=("Arial", 11), bg="#34495e", fg="#ecf0f1")
    sender_entry.grid(row=0, column=1, sticky="ew", padx=(10, 0), pady=4)

    tk.Label(email_fields_frame, text="SMTP Password:", font=("Arial", 10), 
             fg="#ecf0f1", bg="#2c3e50").grid(row=1, column=0, sticky="w", pady=4)
    smtp_entry = tk.Entry(email_fields_frame, show='*', font=("Arial", 11), bg="#34495e", fg="#ecf0f1")
    smtp_entry.grid(row=1, column=1, sticky="ew", padx=(10, 0), pady=4)

    tk.Label(email_fields_frame, text="Receiver Email:", font=("Arial", 10), 
             fg="#ecf0f1", bg="#2c3e50").grid(row=2, column=0, sticky="w", pady=4)
    receiver_entry = tk.Entry(email_fields_frame, font=("Arial", 11), bg="#34495e", fg="#ecf0f1")
    receiver_entry.grid(row=2, column=1, sticky="ew", padx=(10, 0), pady=4)

    # Button frame
    button_frame = tk.Frame(main_container, bg="#2c3e50")
    button_frame.grid(row=5, column=0, sticky="ew", pady=20)
    button_frame.grid_columnconfigure(0, weight=1)
    button_frame.grid_columnconfigure(1, weight=1)

    def process_hide():
        media_path = path_entry.get().strip()
        message = msg_entry.get('1.0', tk.END).strip()
        media_type_val = media_type.get()
        
        if not media_path:
            messagebox.showerror('Error', f'Select a {media_type_val} file')
            return
        if not message:
            messagebox.showerror('Error', 'Enter a secret message')
            return
            
        if media_type_val == "gif" and not is_gif_file_supported(media_path):
            messagebox.showerror('Error', 
                'Selected file is not a supported GIF format.\n'
                'Please use animated GIF files for GIF steganography.')
            return

        loading = tk.Toplevel(hide_window)
        loading.title('Processing')
        loading.geometry('300x100')
        loading.transient(hide_window)
        loading.grab_set()
        loading.grid_columnconfigure(0, weight=1)
        loading.grid_rowconfigure(0, weight=1)
        tk.Label(loading, text='Hiding and encrypting...', font=("Arial", 12)).grid(row=0, column=0)

        def worker():
            try:
                # Encrypt message
                key = Fernet.generate_key()
                f = Fernet(key)
                token = f.encrypt(message.encode())

                # Embed into media based on type
                if media_type_val == "image":
                    out_path = embed_bytes_into_image(media_path, token, output_path='encoded_image.png')
                elif media_type_val == "audio":
                    out_path = embed_bytes_into_audio(media_path, token, output_path='encoded_audio.wav')
                else:  # gif
                    out_path = embed_bytes_into_gif(media_path, token, output_path='encoded_gif.zip')

                # If user provided sender & receiver, attempt to send
                sender = sender_entry.get().strip()
                smtp_pw = smtp_entry.get().strip()
                receiver = receiver_entry.get().strip()

                if sender and smtp_pw and receiver:
                    subject = 'Encrypted Media and Key'
                    email_msg = f'The encryption key is:\n{key.decode()}'
                    ok, resp = send_email(sender, smtp_pw, receiver, subject, email_msg, out_path)
                    loading.destroy()
                    if ok:
                        messagebox.showinfo('Success', f'Text hidden and email sent!\nKey: {key.decode()}')
                    else:
                        messagebox.showwarning('Partial Success', f'Text hidden but email failed: {resp}\nKey: {key.decode()}')
                else:
                    loading.destroy()
                    messagebox.showinfo('Success', f'Text hidden successfully!\nKey: {key.decode()}')

                hide_window.destroy()
            except Exception as e:
                loading.destroy()
                messagebox.showerror('Error', str(e))

        threading.Thread(target=worker, daemon=True).start()

    tk.Button(button_frame, text='Hide Text', font=("Arial", 14, "bold"), 
              bg='#2ecc71', fg='white', command=process_hide, pady=12).grid(row=0, column=0, sticky="ew", padx=(0, 10))
    
    tk.Button(button_frame, text='Cancel', font=("Arial", 14, "bold"), 
              bg='#e74c3c', fg='white', command=hide_window.destroy, pady=12).grid(row=0, column=1, sticky="ew", padx=(10, 0))

# ---------- GUI: Extract Text ----------

def extract_text():
    extract_window = tk.Toplevel(root)
    extract_window.title('Extract Text from Media')
    extract_window.geometry("700x600")
    extract_window.configure(bg='#2c3e50')
    extract_window.resizable(True, True)
    extract_window.transient(root)
    extract_window.grab_set()
    
    extract_window.grid_columnconfigure(0, weight=1)
    extract_window.grid_rowconfigure(0, weight=1)

    main_container = tk.Frame(extract_window, bg='#2c3e50')
    main_container.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
    main_container.grid_columnconfigure(0, weight=1)

    tk.Label(main_container, text='Extract Hidden Text', font=("Arial", 22, "bold"), 
             fg='#ecf0f1', bg='#2c3e50').grid(row=0, column=0, pady=(0, 20), sticky="w")

    # Media type selection
    media_frame = tk.Frame(main_container, bg="#2c3e50")
    media_frame.grid(row=1, column=0, sticky="ew", pady=(0, 15))
    media_frame.grid_columnconfigure(0, weight=1)
    
    tk.Label(media_frame, text="Media Type:", font=("Arial", 12, "bold"), 
             fg="#ecf0f1", bg="#2c3e50").grid(row=0, column=0, sticky="w")
    
    media_type = tk.StringVar(value="image")
    
    type_frame = tk.Frame(media_frame, bg="#2c3e50")
    type_frame.grid(row=1, column=0, sticky="w", pady=8)
    
    tk.Radiobutton(type_frame, text="Image", variable=media_type, value="image", 
                  font=("Arial", 11), bg="#2c3e50", fg="#ecf0f1", selectcolor="#34495e").pack(side='left', padx=15)
    tk.Radiobutton(type_frame, text="Audio (WAV only)", variable=media_type, value="audio", 
                  font=("Arial", 11), bg="#2c3e50", fg="#ecf0f1", selectcolor="#34495e").pack(side='left', padx=15)
    tk.Radiobutton(type_frame, text="GIF (ZIP format)", variable=media_type, value="gif", 
                  font=("Arial", 11), bg="#2c3e50", fg="#ecf0f1", selectcolor="#34495e").pack(side='left', padx=15)

    # File selection
    file_frame = tk.Frame(main_container, bg='#2c3e50')
    file_frame.grid(row=2, column=0, sticky="ew", pady=(0, 20))
    file_frame.grid_columnconfigure(0, weight=1)
    
    tk.Label(file_frame, text='Media File:', font=("Arial", 12, "bold"), 
             fg='#ecf0f1', bg='#2c3e50').grid(row=0, column=0, sticky="w")
    
    path_entry_frame = tk.Frame(file_frame, bg='#2c3e50')
    path_entry_frame.grid(row=1, column=0, sticky="ew", pady=12)
    path_entry_frame.grid_columnconfigure(0, weight=1)
    
    path_entry = tk.Entry(path_entry_frame, font=("Arial", 11), bg='#34495e', fg='#ecf0f1')
    path_entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))

    def browse_file():
         
        media_type_val = media_type.get()
        filetypes = [("All files", "*.*")]
            
        p = filedialog.askopenfilename(filetypes=filetypes)
        if p:
            path_entry.delete(0, tk.END)
            path_entry.insert(0, p)
    
    tk.Button(path_entry_frame, text='Browse', font=("Arial", 11, "bold"), 
              command=browse_file, bg='#3498db', fg='white', width=10).grid(row=0, column=1)

    # Key input
    key_frame = tk.Frame(main_container, bg='#2c3e50')
    key_frame.grid(row=3, column=0, sticky="ew", pady=(0, 30))
    key_frame.grid_columnconfigure(0, weight=1)
    
    tk.Label(key_frame, text='Encryption Key:', font=("Arial", 12, "bold"), 
             fg='#ecf0f1', bg='#2c3e50').grid(row=0, column=0, sticky="w")
    
    key_entry = tk.Entry(key_frame, font=("Arial", 11), bg='#34495e', fg='#ecf0f1')
    key_entry.grid(row=1, column=0, sticky="ew", pady=12)

    # Button frame
    button_frame = tk.Frame(main_container, bg='#2c3e50')
    button_frame.grid(row=4, column=0, sticky="ew", pady=20)
    button_frame.grid_columnconfigure(0, weight=1)
    button_frame.grid_columnconfigure(1, weight=1)

    def process_extract():
        p = path_entry.get().strip()
        key_str = key_entry.get().strip()
        media_type_val = media_type.get()
        
        if not p:
            messagebox.showerror('Error', f'Select a {media_type_val} file')
            return
        if not key_str:
            messagebox.showerror('Error', 'Enter encryption key')
            return

        loading = tk.Toplevel(extract_window)
        loading.title('Processing')
        loading.geometry('300x100')
        loading.transient(extract_window)
        loading.grab_set()
        loading.grid_columnconfigure(0, weight=1)
        loading.grid_rowconfigure(0, weight=1)
        tk.Label(loading, text='Extracting...', font=("Arial", 12)).grid(row=0, column=0)

        def worker():
            try:
                # Extract based on media type
                if media_type_val == "image":
                    data = extract_bytes_from_image(p)
                elif media_type_val == "audio":
                    data = extract_bytes_from_audio(p)
                else:  # gif
                    data = extract_bytes_from_gif(p)
                    
                f = Fernet(key_str.encode())
                decrypted = f.decrypt(data).decode()
                loading.destroy()
                messagebox.showinfo('Extracted Message', decrypted)
                extract_window.destroy()
            except InvalidToken:
                loading.destroy()
                messagebox.showerror('Error', 'Invalid key or corrupted data (decryption failed).')
            except Exception as e:
                loading.destroy()
                messagebox.showerror('Error', str(e))

        threading.Thread(target=worker, daemon=True).start()

    tk.Button(button_frame, text='Extract Text', font=("Arial", 14, "bold"), 
              bg='#e74c3c', fg='white', command=process_extract, pady=12).grid(row=0, column=0, sticky="ew", padx=(0, 10))
    
    tk.Button(button_frame, text='Cancel', font=("Arial", 14, "bold"), 
              bg='#95a5a6', fg='white', command=extract_window.destroy, pady=12).grid(row=0, column=1, sticky="ew", padx=(10, 0))

# ---------- Main Window ----------
root = tk.Tk()
root.title('Advanced Steganography - Secure Text Hiding')
# Set to fullscreen
root.attributes('-fullscreen', True)
root.configure(bg='#2c3e50')

# Add escape key to exit fullscreen
def toggle_fullscreen(event=None):
    root.attributes('-fullscreen', False)

def on_closing():
    root.destroy()

root.bind('<Escape>', toggle_fullscreen)
root.protocol("WM_DELETE_WINDOW", on_closing)

header = tk.Frame(root, bg='#1a2530', height=80)
header.pack(fill='x')

tk.Label(header, text='🔐 SteganoVault Pro', font=('Arial', 28, 'bold'), fg='#ecf0f1', bg='#1a2530').pack(side='left', padx=30)

# Add fullscreen toggle button
def toggle_fs():
    root.attributes('-fullscreen', not root.attributes('-fullscreen'))

fs_button = tk.Button(header, text='⛶', font=('Arial', 16), command=toggle_fs, 
                     bg='#1a2530', fg='#ecf0f1', relief='flat', bd=0)
fs_button.pack(side='right', padx=20)

main_frame = tk.Frame(root, bg='#2c3e50')
main_frame.pack(fill='both', expand=True, padx=40, pady=30)

# Left canvas with your specified image
try:
    img = Image.open(r"C:\Users\reanu\Downloads\Flux_Dev_A_futuristic_digital_artwork_illustrating_the_concept_0.jpg")
    # Resize image to fit better in fullscreen
    screen_width = root.winfo_screenwidth()
    screen_height = root.winfo_screenheight()
    img.thumbnail((screen_width // 2, screen_height - 200))
    img_tk = ImageTk.PhotoImage(img)
except Exception as e:
    # Fallback if image is not found
    print(f"Error loading image: {e}")
    img = Image.new('RGB', (800, 600), color='#34495e')
    draw = ImageDraw.Draw(img)
    for i in range(0, 800, 40):
        for j in range(0, 600, 40):
            if (i//40 + j//40) % 2 == 0:
                draw.rectangle([i, j, i+20, j+20], fill='#2c3e50')
    img_tk = ImageTk.PhotoImage(img)

canvas = tk.Canvas(main_frame, width=800, height=600, bg='#34495e', highlightthickness=0)
canvas.grid(row=0, column=0, padx=(0, 40), pady=10)
canvas.create_image(400, 300, anchor='center', image=img_tk)
canvas.create_rectangle(0, 500, 800, 600, fill='#1a2530', outline='')
canvas.create_text(400, 530, text='🔐 Advanced Steganography', font=('Arial', 24, 'bold'), fill='white')
canvas.create_text(400, 560, text='Hide your secrets in Images, Audio & GIF', font=('Arial', 14, 'italic'), fill='#1abc9c')
canvas.create_rectangle(20, 20, 780, 580, outline='#ecf0f1', width=3, dash=(8, 8))

right_frame = tk.Frame(main_frame, bg='#2c3e50')
right_frame.grid(row=0, column=1, padx=(40, 0), pady=10, sticky='n')

tk.Label(right_frame, text='Steganography Tools', font=('Arial', 24, 'bold'), fg='#1abc9c', bg='#2c3e50').pack(pady=30)

btn_style = {
    'font': ('Arial', 16, 'bold'),
    'bg': '#2c3e50',
    'fg': 'white',
    'relief': 'flat',
    'width': 25,
    'pady': 20,
    'cursor': 'hand2'
}

btn_hide = tk.Button(right_frame, text='🔒 Hide Text', command=hide_text, **btn_style)
btn_hide.pack(pady=20)
btn_extract = tk.Button(right_frame, text='🔓 Extract Text', command=extract_text, **btn_style)
btn_extract.pack(pady=20)

# Add new features label
features_label = tk.Label(right_frame, 
                         text="Supported Media:\n• Images (PNG, JPEG, BMP)\n• Audio (WAV format only)\n• GIF (Animated GIF files)\n• Secure AES-128 Encryption\n• Email Integration\n• Fullscreen Mode", 
                         font=('Arial', 12), fg='#bdc3c7', bg='#2c3e50', justify='left')
features_label.pack(pady=30)

footer = tk.Frame(root, bg='#1a2530', height=50)
footer.pack(fill='x', side='bottom')

tk.Label(footer, 
         text='© 2025 SteganoVault Pro | Secure Text Hiding in Images, Audio & GIF | Supraja Technologies | Press ESC to exit fullscreen', 
         font=('Arial', 10), fg='#bdc3c7', bg='#1a2530').pack(pady=15)

root.mainloop()