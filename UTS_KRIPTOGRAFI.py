import os
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import pad, unpad

def generate_key(password: str, salt: bytes) -> bytes:
    """Mengubah password text menjadi key 256-bit menggunakan PBKDF2."""
    return PBKDF2(password, salt, dkLen=32, count=1000)

def encrypt_file(file_path: str, password: str):
    """Mengenkripsi file menggunakan AES-CBC."""
    try:
        # 1. Membaca data asli dari file
        with open(file_path, 'rb') as f:
            plaintext = f.read()
        
        # 2. Generate Salt dan IV (Initialization Vector) acak
        salt = os.urandom(16)
        iv = os.urandom(16)
        
        # 3. Generate Kunci dari Password
        key = generate_key(password, salt)
        
        # 4. Inisialisasi Cipher AES mode CBC dan lakukan Padding pada plaintext
        cipher = AES.new(key, AES.MODE_CBC, iv)
        ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))
        
        # 5. Simpan Salt, IV, dan Ciphertext ke file baru (.enc)
        output_path = file_path + ".enc"
        with open(output_path, 'wb') as f:
            f.write(salt)
            f.write(iv)
            f.write(ciphertext)
            
        print("\n" + "─"*45)
        print(" PROSES ENKRIPSI BERHASIL")
        print("─"*45)
        print(f" File Sumber : {file_path}")
        print(f" File Output : {output_path}")
        print("─"*45)

    except FileNotFoundError:
        print(f"\n ERROR: File '{file_path}' tidak ditemukan.")
    except Exception as e:
        print(f"\n ERROR: Terjadi kesalahan saat enkripsi: {e}")

def decrypt_file(encrypted_file_path: str, password: str):
    """Mendekripsi file AES-CBC kembali ke file asal."""
    try:
        # 1. Membaca isi file terenkripsi
        with open(encrypted_file_path, 'rb') as f:
            salt = f.read(16)        # 16 byte pertama adalah salt
            iv = f.read(16)          # 16 byte berikutnya adalah IV
            ciphertext = f.read()    # Sisanya adalah data terenkripsi
            
        # 2. Generate Kunci kembali menggunakan password dan salt yang sama
        key = generate_key(password, salt)
        
        # 3. Inisialisasi Cipher untuk Dekripsi
        cipher = AES.new(key, AES.MODE_CBC, iv)
        plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)
        
        # 5. Simpan hasil dekripsi ke file baru
        if encrypted_file_path.endswith(".txt.enc"):
            output_path = encrypted_file_path.replace(".txt.enc", "_decrypted.txt")
        elif encrypted_file_path.endswith(".enc"):
            output_path = encrypted_file_path.replace(".enc", "_decrypted")
        else:
            output_path = encrypted_file_path + "_decrypted"

        with open(output_path, 'wb') as f:
            f.write(plaintext)
            
        print("\n" + "─"*45)
        print(" PROSES DEKRIPSI BERHASIL")
        print("─"*45)
        print(f" File Sumber : {encrypted_file_path}")
        print(f" File Output : {output_path}")
        print("─"*45)
        
    except FileNotFoundError:
        print(f"\n ERROR: File '{encrypted_file_path}' tidak ditemukan.")
    except (ValueError, KeyError):
        print("\n DEKRIPSI GAGAL: Password salah atau format file rusak.")
    except Exception as e:
        print(f"\n ERROR: Terjadi kesalahan saat dekripsi: {e}")

# --- Menu Utama Program ---
if __name__ == "__main__":
    print("\n" + "═"*45)
    print("         APLIKASI ENKRIPSI FILE AES          ")
    print("═"*45)
    print(" [1] Encrypt File (Mengunci)")
    print(" [2] Decrypt File (Membuka)")
    print("─"*45)
    
    pilihan = input(" Pilih menu (1/2): ").strip()
    
    if pilihan in ["1", "2"]:
        print("\n" + "┌" + "─"*43 + "┐")
        if pilihan == "1":
            print("│               MENU ENKRIPSI               │")
        else:
            print("│               MENU DEKRIPSI               │")
        print("└" + "─"*43 + "┘")
        
        target_file = input(" Masukkan nama/path file : ").strip()
        pwd = input(" Masukkan Password/Key   : ")
        
        if pilihan == "1":
            encrypt_file(target_file, pwd)
        else:
            encrypt_file(target_file, pwd) if pilihan == "1" else decrypt_file(target_file, pwd)
    else:
        print("\n ERROR: Pilihan menu tidak valid!")