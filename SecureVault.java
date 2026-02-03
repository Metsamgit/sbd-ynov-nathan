import javax.crypto.*;
import javax.crypto.spec.*;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;

/*
 * SecureVault - coffre fort pour les rapports clients
 *
 * triade CIA:
 * - confidentialite = chiffrement AES
 * - integrite = HMAC pour checker si c'est modifie
 * - disponibilite = backup au cas ou
 */
public class SecureVault {

    private static final String VAULT_DIR = "vault";
    private static final String BACKUP_DIR = "vault/backup";
    private static final String KEY_FILE = "vault/.secret.key";
    private static final int KEY_SIZE = 256;
    private static final int IV_LEN = 12;
    private static final int TAG_LEN = 128;

    private SecretKey aesKey;
    private SecretKey hmacKey;

    public SecureVault() throws Exception {
        // init les dossiers
        Files.createDirectories(Paths.get(VAULT_DIR));
        Files.createDirectories(Paths.get(BACKUP_DIR));

        loadKeys();
    }

    // charge les cles, ou les genere si elles existent pas
    private void loadKeys() throws Exception {
        File f = new File(KEY_FILE);

        if (f.exists()) {
            byte[] data = Files.readAllBytes(f.toPath());
            aesKey = new SecretKeySpec(Arrays.copyOfRange(data, 0, 32), "AES");
            hmacKey = new SecretKeySpec(Arrays.copyOfRange(data, 32, 64), "HmacSHA256");
            System.out.println(">> Cles chargees");
        } else {
            // genere les cles
            KeyGenerator kg = KeyGenerator.getInstance("AES");
            kg.init(KEY_SIZE, new SecureRandom());
            aesKey = kg.generateKey();

            byte[] hmacBytes = new byte[32];
            new SecureRandom().nextBytes(hmacBytes);
            hmacKey = new SecretKeySpec(hmacBytes, "HmacSHA256");

            // save les 2 cles
            byte[] toSave = new byte[64];
            System.arraycopy(aesKey.getEncoded(), 0, toSave, 0, 32);
            System.arraycopy(hmacBytes, 0, toSave, 32, 32);
            Files.write(f.toPath(), toSave);

            System.out.println(">> Cles generees");
        }
    }

    // chiffre avec AES-GCM
    private byte[] chiffrer(byte[] input) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] iv = new byte[IV_LEN];
        new SecureRandom().nextBytes(iv);

        c.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(TAG_LEN, iv));
        byte[] encrypted = c.doFinal(input);

        // iv + data chiffree
        byte[] res = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, res, 0, iv.length);
        System.arraycopy(encrypted, 0, res, iv.length, encrypted.length);
        return res;
    }

    // dechiffre
    private byte[] dechiffrer(byte[] input) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] iv = Arrays.copyOfRange(input, 0, IV_LEN);
        byte[] data = Arrays.copyOfRange(input, IV_LEN, input.length);

        c.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(TAG_LEN, iv));
        return c.doFinal(data);
    }

    // calcule le hmac
    private byte[] getHmac(byte[] data) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(hmacKey);
        return m.doFinal(data);
    }

    // verifie le hmac
    private boolean verifHmac(byte[] data, byte[] expected) throws Exception {
        return MessageDigest.isEqual(getHmac(data), expected);
    }

    // sauvegarde un rapport
    public void save(String clientId, String content) throws Exception {
        System.out.println("\n--- Save: " + clientId + " ---");

        String raw = clientId + "|" + System.currentTimeMillis() + "|" + content;

        // chiffrement
        byte[] encrypted = chiffrer(raw.getBytes("UTF-8"));
        System.out.println("  [x] Chiffre");

        // hmac
        byte[] hmac = getHmac(encrypted);
        System.out.println("  [x] HMAC");

        // on concat tout: hmac + encrypted
        byte[] finalData = new byte[32 + encrypted.length];
        System.arraycopy(hmac, 0, finalData, 0, 32);
        System.arraycopy(encrypted, 0, finalData, 32, encrypted.length);

        // write
        String fname = clientId.replaceAll("[^a-zA-Z0-9_-]", "_") + ".vault";
        Files.write(Paths.get(VAULT_DIR, fname), finalData);
        Files.write(Paths.get(BACKUP_DIR, fname), finalData); // backup
        System.out.println("  [x] Ecrit + backup");

        System.out.println(">> Done");
    }

    // lit un rapport
    public String read(String clientId) throws Exception {
        System.out.println("\n--- Read: " + clientId + " ---");

        String fname = clientId.replaceAll("[^a-zA-Z0-9_-]", "_") + ".vault";
        Path main = Paths.get(VAULT_DIR, fname);
        Path backup = Paths.get(BACKUP_DIR, fname);

        byte[] fileData;
        boolean fromBackup = false;

        // essaie principal sinon backup
        if (Files.exists(main)) {
            fileData = Files.readAllBytes(main);
            System.out.println("  [x] Lu depuis principal");
        } else if (Files.exists(backup)) {
            fileData = Files.readAllBytes(backup);
            fromBackup = true;
            System.out.println("  [x] Principal ko, lu depuis backup");
        } else {
            throw new FileNotFoundException("rapport pas trouve");
        }

        // split hmac et data
        byte[] hmac = Arrays.copyOfRange(fileData, 0, 32);
        byte[] encrypted = Arrays.copyOfRange(fileData, 32, fileData.length);

        // check integrite
        if (!verifHmac(encrypted, hmac)) {
            System.out.println("  [!] HMAC fail");

            // si c'etait le principal, try backup
            if (!fromBackup && Files.exists(backup)) {
                System.out.println("  [!] On try le backup...");
                fileData = Files.readAllBytes(backup);
                hmac = Arrays.copyOfRange(fileData, 0, 32);
                encrypted = Arrays.copyOfRange(fileData, 32, fileData.length);

                if (!verifHmac(encrypted, hmac)) {
                    throw new SecurityException("tout est corrompu rip");
                }
                System.out.println("  [x] Backup ok");
            } else {
                throw new SecurityException("fichier corrompu");
            }
        } else {
            System.out.println("  [x] Integrite ok");
        }

        // dechiffre
        byte[] decrypted = dechiffrer(encrypted);
        System.out.println("  [x] Dechiffre");

        String[] parts = new String(decrypted, "UTF-8").split("\\|", 3);
        System.out.println(">> Done - client: " + parts[0] + ", date: " + new Date(Long.parseLong(parts[1])));

        return parts[2];
    }

    // liste les rapports
    public void list() throws IOException {
        System.out.println("\n--- Rapports ---");
        File dir = new File(VAULT_DIR);
        File[] files = dir.listFiles((d, n) -> n.endsWith(".vault"));

        if (files == null || files.length == 0) {
            System.out.println("  vide");
            return;
        }

        for (File file : files) {
            String id = file.getName().replace(".vault", "");
            boolean bkp = Files.exists(Paths.get(BACKUP_DIR, file.getName()));
            System.out.println("  - " + id + (bkp ? " [bkp ok]" : " [no bkp]"));
        }
    }

    // supprime un rapport
    public void delete(String clientId) throws IOException {
        String fname = clientId.replaceAll("[^a-zA-Z0-9_-]", "_") + ".vault";
        boolean ok = Files.deleteIfExists(Paths.get(VAULT_DIR, fname));
        ok = Files.deleteIfExists(Paths.get(BACKUP_DIR, fname)) || ok;
        System.out.println(ok ? ">> Supprime" : ">> Pas trouve");
    }

    // pour les tests - corrompt le fichier principal
    public void corrompreFichier(String clientId) throws IOException {
        String fname = clientId.replaceAll("[^a-zA-Z0-9_-]", "_") + ".vault";
        Path p = Paths.get(VAULT_DIR, fname);
        if (Files.exists(p)) {
            byte[] d = Files.readAllBytes(p);
            d[40] ^= 0xFF; // flip quelques bits
            d[41] ^= 0xFF;
            Files.write(p, d);
            System.out.println(">> Corrompu");
        }
    }

    // pour les tests - supprime le principal
    public void deletePrincipal(String clientId) throws IOException {
        String fname = clientId.replaceAll("[^a-zA-Z0-9_-]", "_") + ".vault";
        if (Files.deleteIfExists(Paths.get(VAULT_DIR, fname))) {
            System.out.println(">> Principal supprime");
        }
    }

    public static void main(String[] args) {
        try {
            SecureVault vault = new SecureVault();
            Scanner sc = new Scanner(System.in);

            System.out.println("\n=== SECURE VAULT ===");
            System.out.println("AES-256 + HMAC + Backup\n");

            while (true) {
                System.out.println("1. Save  2. Read  3. List  4. Delete  5. [test]Corrupt  6. [test]DelMain  0. Exit");
                System.out.print("> ");

                String c = sc.nextLine().trim();

                if (c.equals("1")) {
                    System.out.print("client id: ");
                    String id = sc.nextLine().trim();
                    System.out.print("contenu: ");
                    String txt = sc.nextLine();
                    vault.save(id, txt);
                }
                else if (c.equals("2")) {
                    System.out.print("client id: ");
                    String id = sc.nextLine().trim();
                    try {
                        String r = vault.read(id);
                        System.out.println("\n--- contenu ---\n" + r + "\n---------------");
                    } catch (Exception e) {
                        System.out.println("err: " + e.getMessage());
                    }
                }
                else if (c.equals("3")) {
                    vault.list();
                }
                else if (c.equals("4")) {
                    System.out.print("client id: ");
                    vault.delete(sc.nextLine().trim());
                }
                else if (c.equals("5")) {
                    System.out.print("client id: ");
                    vault.corrompreFichier(sc.nextLine().trim());
                }
                else if (c.equals("6")) {
                    System.out.print("client id: ");
                    vault.deletePrincipal(sc.nextLine().trim());
                }
                else if (c.equals("0")) {
                    break;
                }
            }
            sc.close();

        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
