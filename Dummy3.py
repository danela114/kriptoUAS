import os
import hashlib
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

kunci_rahasia = RSA.generate(2048)
kunci_publik = kunci_rahasia.publickey()

def proses_enkripsi(teks_catatan):
    print(f"Catatan Asli: {teks_catatan}")
        
    salt_data = os.urandom(16)
    obj_hash = hashlib.sha256()
    obj_hash.update(salt_data + teks_catatan.encode())
    hasil_hash = obj_hash.hexdigest()
        
    s_key = get_random_bytes(32) 
    iv_acak = get_random_bytes(16)
        
    hitung_pad = 16 - (len(teks_catatan) % 16)
    teks_padded = teks_catatan + (chr(hitung_pad) * hitung_pad)
    
    cipher_aes = AES.new(s_key, AES.MODE_CBC, iv_acak)
    cipher_text = cipher_aes.encrypt(teks_padded.encode())

    cipher_rsa = PKCS1_OAEP.new(kunci_publik)
    enc_s_key = cipher_rsa.encrypt(s_key)
        
    print("\n--- DATA HASIL ENKRIPSI ---")
    print("Salt (Hex)     :", salt_data.hex())
    print("Hash SHA256    :", hasil_hash)
    print("IV AES (Hex)   :", iv_acak.hex())
    print("Ciphertext     :", cipher_text.hex())
    print("Encrypted Key  :", enc_s_key.hex()[:50] + "...")
    
    return cipher_text, enc_s_key, iv_acak

def proses_dekripsi(cipher_text, enc_s_key, iv_acak):    
    dec_rsa = PKCS1_OAEP.new(kunci_rahasia)
    key_terbuka = dec_rsa.decrypt(enc_s_key)
        
    dec_aes = AES.new(key_terbuka, AES.MODE_CBC, iv_acak)
    teks_mentah = dec_aes.decrypt(cipher_text).decode()
    
    # Bersihkan padding
    isi_pad = ord(teks_mentah[-1])
    teks_asli = teks_mentah[:-isi_pad]
    
    print("\n--- HASIL DEKRIPSI PENERIMA ---")
    print(f"Teks Berhasil Kembali: '{teks_asli}'")

print("====== RUNNING PROGRAM ======")
c_text, e_key, iv = proses_enkripsi("admin123")
proses_dekripsi(c_text, e_key, iv)