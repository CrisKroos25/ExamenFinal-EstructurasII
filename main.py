import rsa, base64, math, time

# --------------------------
# Algoritmo de hash FNV-1a
# --------------------------
def fnv1a(texto):
    h = 2166136261
    for c in texto:
        h ^= ord(c)
        h *= 16777619
        h &= 0xffffffff
    return hex(h)

# --------------------------
# Algoritmo de compresion RLE
# --------------------------
def comprimir_rle(secuencia):
    comprimidos = []
    actual = secuencia[0]
    conteo = 1
    for pixel in secuencia[1:]:
        if pixel == actual:
            conteo += 1
        else:
            comprimidos.append((actual, conteo))
            actual = pixel
            conteo = 1
    comprimidos.append((actual, conteo))
    return comprimidos

def calcular_bits_rle(runs):
    max_run = max(conteo for _, conteo in runs)
    bits_contador = math.ceil(math.log2(max_run + 1))
    bits_totales = len(runs) * (8 + bits_contador)
    return bits_totales, bits_contador, max_run

def descomprimir_rle(runs):
    resultado = ""
    for char, count in runs:
        resultado += char * count
    return resultado



memoria = {
    "mensaje" : None,
    "hash" : None,
    "firma_digital" : None,
    "clave_publica" : None
}


while True:
    print("1. Ingresar mensaje ")
    print("2. Calcular hash (fnv-1) ")
    print("3. Comprimir mensaje (RLE)")
    print("4. Firmar hash con la clave privada RSA")
    print("5. Simular envio")
    print("6. Descomprimir")
    print("7. Verificar autenticidad del mensaje")
    print("8. Salir")
    opcion = input("Seleccione una opcion: ")

    match opcion:
        case "1":
            memoria["mensaje"] = input("Ingresa el mensaje: ")
            print(f"Mensaje: '{memoria['mensaje']}' agregado correctamente")
        case "2":
            if memoria["mensaje"]:
                memoria["hash"] = fnv1a(memoria["mensaje"])
                print(f"El hash generado fue: {memoria['hash']}")
            else:
                print("Escribe un mensaje primero")

        case "3":
            if memoria["mensaje"]:
                original_tamano = len(memoria["mensaje"])

                runs_totales = comprimir_rle(memoria["mensaje"])
                comprimido_tamano = len(runs_totales)

                bits_global, bits_c_global, max_run_global = calcular_bits_rle(runs_totales)

                if original_tamano == 0:
                    porcentaje = 0
                else:
                    porcentaje = (1 - (bits_global / (original_tamano * 8))) * 100

                print(f"\nmax_run={max_run_global}, bits_contador={bits_c_global}, bits_totales={bits_global}")
                print("Texto original:", memoria["mensaje"])
                print("Comprimido RLE:", runs_totales)
                print("Tamaño original:", original_tamano, "caracteres")
                print("Tamaño comprimido:", comprimido_tamano, "caracteres")
                print(f"Compresión lograda: {porcentaje:.2f}%\n")

            else:
                print("Escribe un mensaje primero")

        case "4":
            if memoria["mensaje"] and memoria["hash"]:
                try:
                    # Crear claves
                    public_key, private_key = rsa.newkeys(1024)

                    # Guardar claves
                    with open("clave_publica.pem", "wb") as f:
                        f.write(public_key.save_pkcs1("PEM"))

                    with open("clave_privada.pem", "wb") as f:
                        f.write(private_key.save_pkcs1("PEM"))

                    # Mensaje y firma
                    hash_bytes = memoria["mensaje"].encode("utf-8")
                    firma = rsa.sign(hash_bytes, private_key, "SHA-256")

                    with open("hash.txt", "wb") as f:
                        f.write(hash_bytes)

                    with open("firma.bin", "wb") as f:
                        f.write(firma)

                    print("\n=== CLAVE PRIVADA (PEM) ===")
                    print(private_key.save_pkcs1().decode())

                    print("\n=== CLAVE PÚBLICA (PEM) ===")
                    print(public_key.save_pkcs1().decode())

                    print("\n=== HASH EN TEXTO ===")
                    print(hash_bytes.decode())

                    print("\n=== FIRMA (BASE64) ===")
                    print(base64.b64encode(firma).decode())

                    # Guardar en memoria
                    memoria["firma_digital"] = base64.b64encode(firma).decode()
                    memoria["clave_publica"] = public_key.save_pkcs1().decode()

                except Exception as e:
                    print("Error", f"No se pudo firmar el mensaje:\n{e}", "error")

            else:
                print("Genera el hash antes de firmarlo")

        case "5":
            if memoria["mensaje"] and memoria["hash"]:
                print("Enviando clave publica y mensaje cifrado...")

                time.sleep(2)

                print("\n=== CLAVE PÚBLICA (PEM) ===")
                print(memoria["clave_publica"])

                print("\n=== FIRMA (BASE64) ===")
                print(memoria["firma_digital"])

                print("\n=== MENSAJE CIFRADO ===")
                print(memoria["hash"])
            else:
                print("Genera el mensaje y el hash antes de enviarlo")

        case "6":
            if memoria["mensaje"]:
                runs = comprimir_rle(memoria["mensaje"])
                descomprimido = descomprimir_rle(runs)

                print("\n=== DESCOMPRESIÓN RLE ===")
                print("Runs comprimidos:", runs)
                print("Texto descomprimido:", descomprimido)
                print("Coincide con el original?:", descomprimido == memoria["mensaje"])
            else:
                print("Debes ingresar un mensaje primero.")

        case "7":
            if memoria["mensaje"] and memoria["firma_digital"] and memoria["clave_publica"]:
                try:
                    print("\n=== VERIFICACIÓN DE FIRMA DIGITAL ===")

                    # Cargar clave pública
                    public_key = rsa.PublicKey.load_pkcs1(memoria["clave_publica"].encode())

                    # Decodificar firma
                    firma_bytes = base64.b64decode(memoria["firma_digital"])

                    # Verificar
                    rsa.verify(memoria["mensaje"].encode(), firma_bytes, public_key)

                    print("La firma ES auténtica.")
                    print("El mensaje NO fue alterado.")
                except Exception as e:
                    print("La firma NO es válida o el mensaje fue modificado.")
                    print("Error:", e)
            else:
                print("Debes firmar un mensaje antes de verificarlo.")


        case "8":
            break

