# TR-31 Key Block Support in jPOS

This document provides a comprehensive guide to the newly added support for the **ANSI X9 TR-31** standard for interoperable secure key exchange in jPOS. This feature offers a modern, standardized alternative to the legacy LMK (Local Master Key) variant scheme for key management.

The implementation is based on the [chhil/TR31Keyblock](https://github.com/chhil/TR31Keyblock) library, which has been integrated directly into the jPOS source tree as a new subproject.

## 1. Overview & Core Concepts

TR-31 defines a standard format for wrapping cryptographic keys. A "key block" contains not only the encrypted key material but also metadata (or attributes) about the key, such as its intended usage (e.g., PIN encryption, MACing), algorithm, and exportability rules. This entire block is then protected by a **Key Block Protection Key (KBPK)**.

The new jPOS implementation introduces the following core concepts:

*   **`JSecurityModuleTR31`**: This is the new, primary class for TR-31 key management. It extends the existing `JCESecurityModule` but overrides the core encryption, decryption, import, and export methods to use TR-31 standards instead of LMK variants.
*   **Key Block Protection Keys (KBPKs)**: Instead of using LMK variants to protect keys, the new module uses two dedicated master keys as KBPKs. These keys are responsible for wrapping and unwrapping the TR-31 key blocks.
*   **Dedicated LMK Slots for KBPKs**: The implementation repurposes two LMK slots in the `lmk` file to store the KBPKs:
    *   `LMK0x10`: A 128-bit (or 192-bit) Triple-DES key used as the KBPK for wrapping TDES keys.
    *   `LMK0x11`: A 256-bit AES key used as the KBPK for wrapping AES keys.
    *   **Important**: Unlike legacy LMKs, these keys are used directly for cryptographic operations and are **not** modified with variants.
*   **ASCII Key Block Format**: When using `JSecurityModuleTR31`, the encrypted key data stored within a `SecureDESKey` object is no longer a raw binary hex string. Instead, it is the **full TR-31 key block, represented as a printable ASCII string**.

## 2. Setup and Configuration

To use the new TR-31 functionality, you must configure your LMK file to include the two new KBPKs.

### LMK File Configuration

Your LMK properties file (e.g., `lmk-test`) must contain entries for `LMK0x10` and `LMK0x11`. These keys should be generated securely and stored in the file.

If you are using the `rebuildlmk` option, the `JCESecurityModule` will automatically generate these keys for you.

Here is an example of what the new entries in your LMK file should look like:

```properties
# ... other legacy LMKs (LMK0x00 to LMK0x0e) may be present ...

# TR-31 TDES Key Block Protection Key (192-bit 3DES key)
# This key is used to wrap all TDES keys (ZPK, ZMK, etc.) into TR-31 blocks.
LMK0x10=76ECCB3E9167F18361E068D3BFA1941C76ECCB3E9167F183

# TR-31 AES Key Block Protection Key (256-bit AES key)
# This key is used to wrap all AES keys into TR-31 blocks.
LMK0x11=E4A6AEA6EDFB7435EB1A0DD7C455665F914C5FB8C2BBC8EFF45944274585091C
```

## 3. Programmatic Usage with `JSecurityModuleTR31`

The primary way to interact with the new feature is by using the `org.jpos.security.jceadapter.JSecurityModuleTR31` class. The API is consistent with `JCESecurityModule`, making migration straightforward. The key difference is the nature of the data returned in `SecureDESKey` objects.

### Example: Loading and Exporting a ZPK under a ZMK

This complete example demonstrates a common key management scenario: loading a clear ZMK and a clear ZPK, and then exporting the ZPK wrapped under the ZMK in the TR-31 format.

```java
import org.jpos.core.SimpleConfiguration;
import org.jpos.iso.ISOUtil;
import org.jpos.security.SecureDESKey;
import org.jpos.security.SMAdapter;
import org.jpos.security.jceadapter.JSecurityModuleTR31;
import org.jpos.util.Logger;
import org.jpos.util.SimpleLogListener;

import java.nio.charset.StandardCharsets;
import java.util.Properties;

public class TR31Example {

    public static void main(String[] args) {
        try {
            // 1. Instantiate the new TR-31 security module.
            JSecurityModuleTR31 sm = new JSecurityModuleTR31();

            // 2. Configure the module with the path to your LMK file.
            Properties cfgProps = new Properties();
            // IMPORTANT: Update this path to your LMK file
            cfgProps.setProperty("lmk", "path/to/your/lmk-file"); 
            SimpleConfiguration cfg = new SimpleConfiguration(cfgProps);
            sm.setConfiguration(cfg);
            
            // Optional: Set up a logger
            Logger logger = new Logger();
            logger.addListener(new SimpleLogListener(System.out));
            sm.setLogger(logger, "sm-tr31-example");
            
            System.out.println("JSecurityModuleTR31 initialized successfully.");

            // --- Define clear keys for the example ---
            String clearZmkHex = "0123456789ABCDEFFEDCBA9876543210";
            String clearZpkHex = "112233445566778899AABBCCDDEEFF00";

            // 3. Load the Zone Master Key (ZMK) from its clear value.
            // The security module will wrap it in a TR-31 block using the TDES KBPK (LMK0x10).
            System.out.println("\n--- Step 1: Loading ZMK ---");
            SecureDESKey zmkUnderKbpk = sm.formKEYfromClearComponents(
                    SMAdapter.LENGTH_DES3_2KEY,
                    "ZMK",
                    clearZmkHex
            );
            System.out.println("ZMK loaded and wrapped under internal KBPK.");
            System.out.println("  > KCV: " + ISOUtil.hexString(zmkUnderKbpk.getKeyCheckValue()));
            // The "encrypted" bytes are now the ASCII TR-31 block.
            System.out.println("  > Key Block (under KBPK): " + new String(zmkUnderKbpk.getKeyBytes(), StandardCharsets.US_ASCII));
            
            // 4. Load the Zone PIN Key (ZPK) from its clear value.
            // It will also be wrapped in a TR-31 block under the TDES KBPK.
            System.out.println("\n--- Step 2: Loading ZPK ---");
            SecureDESKey zpkUnderKbpk = sm.formKEYfromClearComponents(
                    SMAdapter.LENGTH_DES3_2KEY,
                    "ZPK",
                    clearZpkHex
            );
            System.out.println("ZPK loaded and wrapped under internal KBPK.");
            System.out.println("  > KCV: " + ISOUtil.hexString(zpkUnderKbpk.getKeyCheckValue()));

            // 5. Export the ZPK, encrypting it under the ZMK for transport.
            // The security module unwraps both keys, performs the encryption, 
            // and creates a NEW TR-31 key block for the exported key.
            System.out.println("\n--- Step 3: Exporting ZPK under ZMK ---");
            byte[] exportedZpkBlockBytes = sm.exportKey(zpkUnderKbpk, zmkUnderKbpk);
            String finalKeyBlockForTransport = new String(exportedZpkBlockBytes, StandardCharsets.US_ASCII);

            System.out.println("🎉 SUCCESS! Final Key Block created for transport:");
            System.out.println("  > " + finalKeyBlockForTransport);
            
            // 6. (Verification) Import the key back to ensure correctness.
            System.out.println("\n--- Step 4: Verifying by Importing the Key Block ---");
            SecureDESKey importedZpk = sm.importKey(
                SMAdapter.LENGTH_DES3_2KEY, 
                "ZPK", 
                exportedZpkBlockBytes, 
                zmkUnderKbpk, 
                false
            );
            System.out.println("Key imported successfully.");
            System.out.println("  > Original KCV:   " + ISOUtil.hexString(zpkUnderKbpk.getKeyCheckValue()));
            System.out.println("  > Imported KCV:   " + ISOUtil.hexString(importedZpk.getKeyCheckValue()));
            if (ISOUtil.hexString(zpkUnderKbpk.getKeyCheckValue()).equals(ISOUtil.hexString(importedZpk.getKeyCheckValue()))) {
                System.out.println("✅ Verification PASSED: KCVs match.");
            } else {
                System.err.println("❌ Verification FAILED: KCVs do not match.");
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
```

## 4. Command-Line Usage with `Console`

The `org.jpos.security.jceadapter.Console` utility has been updated to support TR-31 operations.

### The `-tr31` Flag

To enable TR-31 mode, you must add the **`-tr31`** flag to the command line. When this flag is present, the console will use `JSecurityModuleTR31` instead of the legacy module. This changes the behavior of several commands:

*   Any command that expects an encrypted key (like `CK`, `KE`, `IK`) will now expect a **TR-31 key block string** instead of a hex string.
*   Any command that outputs an encrypted key (like `FK`) will output a **TR-31 key block string**.

### New and Updated Commands

Here are examples of how to use the console in TR-31 mode.

**`FK` (Form Key)**
Forms a key from clear components and wraps it under the appropriate KBPK.

```bash
# Forms a 128-bit ZPK and outputs the TR-31 block protected by the LMK file's KBPK
java org.jpos.security.jceadapter.Console -tr31 -lmk lmk-file FK 128 ZPK 0101010101010101FEFEFEFEFEFEFEF
```

```
Expected Output:
Welcome to JCE Security Module console commander!
Mode: TR-31 Key Management Enabled
<log realm="jce-security-module-console" at="2025-10-22T11:43:09.142029" lifespan="62ms">
  <jce-provider/>
</log>
<log realm="jce-security-module-console" at="2025-10-22T11:43:09.179148">
  <local-master-keys>
    Loaded successfully from file: "path to lmk-test"
  </local-master-keys>
</log>
<log realm="jce-security-module-console" at="2025-10-22T11:43:09.370407" lifespan="33ms">
  <s-m-operation>
    <command name="Form Key from Three Clear Components">
      <parameter name="Key Length">
        128
      </parameter>
      <parameter name="Key Type">
        ZMK
      </parameter>
      <parameter name="Component 1 Check Value">
        9295B5
      </parameter>
      <parameter name="Component 2 Check Value">
        8CA64D
      </parameter>
      <parameter name="Component 3 Check Value">
        8CA64D
      </parameter>
    </command>
    <result name="Formed Key">
      <secure-des-key length="128" type="ZMK" variant="0" scheme="X">
        <data>42303038304B3054423030453030303038463836364637333635353131374545313338373346324330313834433734453137453130344335413333444142383245393330444341373842464337343931</data>
        <check-value>9295B5</check-value>
      </secure-des-key>
    </result>
  </s-m-operation>
</log>
Formed Key under LMK:
  Key Type: ZMK
  Key Check Value: 9295B5
  Key Data (under LMK): B0080K0TB00E00008F866F73655117EE13873F2C0184C74E17E104C5A33DAB82E930DCA78BFC7491
```
similarly for ZPK 
```
Formed Key under LMK:
  Key Type: ZPK
  Key Check Value: 110D81
  Key Data (under LMK): B0080P0TB00E0000D56FF0B236A07399D898F7E86ECFB0198EA0195295CEC98D366C15F1AB5AA09A
```
Note : with and without `-tr31` the key check value must be the same.

**`KET` (Key Export TR-31)**
Exports a key from KBPK protection into a new TR-31 block protected by a Key Encryption Key (KEK), such as a ZMK.

```bash
# Usage: 
# KET <keyLen> <keyType> <KEY_under_KBPK_Block> <KEY_KCV_Hex> \
#     <kekLen> <kekType> <KEK_under_KBPK_Block> <KEK_KCV_Hex>

# Example:
java org.jpos.security.jceadapter.Console -tr31 -lmk lmk-file KET \
128 ZPK "B0080P0TB00E0000D56FF0B236A07399D898F7E86ECFB0198EA0195295CEC98D366C15F1AB5AA09A" 110D81 \
128 ZMK "B0080K0TB00E00008F866F73655117EE13873F2C0184C74E17E104C5A33DAB82E930DCA78BFC7491" 9295B5

```

```
Welcome to JCE Security Module console commander!
Mode: TR-31 Key Management Enabled
<log realm="jce-security-module-console" at="2025-10-22T11:56:34.201648" lifespan="62ms">
  <jce-provider/>
</log>
<log realm="jce-security-module-console" at="2025-10-22T11:56:34.233480">
  <local-master-keys>
    Loaded successfully from file: "path to lmk-test"
  </local-master-keys>
</log>
Exported TR-31 Key Block: B0080P0TB00E00006991AB3DC47C55BABDF1DD22EEC6DCF4845BE72940A5889AA86D1BD4D6FF1E76
```

**`IKT` (Key Import TR-31)**
Imports a key from a TR-31 block (protected by a KEK) and re-wraps it under the local KBPK.

```bash
# Usage:
# IKT <keyLen> <keyType> <TR31_KeyBlock_to_Import> \
#     <kekLen> <kekType> <KEK_under_KBPK_Block> <KEK_KCV_Hex>

# Example:
java org.jpos.security.jceadapter.Console -tr31 -lmk lmk-file IKT \
128 ZPK "B0080P0EB00E0000...<zpk_under_zmk_block>" \
128 ZMK "B0080K0EB00E0000...<zmk_under_kbpk_block>" A1B2C3

# Expected Output:
# Successfully imported TR-31 Key Block.
#   Imported Key under LMK: B0080P0EB00E0000... (The new block of ZPK under KBPK)
#   KCV: 979685
```

**CVT (convert Key)**

To convert keys between the legacy variant format and the TR-31 format.


```bash

# Usage:
# CVT <direction> <keyLen> <keyType> <sourceKeyData>
# direction: Either variant-to-tr31 or tr31-to-variant.
# sourceKeyData: The encrypted key. This must be a hex string for variant keys and a TR-31 block string (in quotes) for TR-31 keys.

java org.jpos.security.jceadapter.Console -lmk lmk-file CVT variant-to-tr31 128 ZPK 62B3A99A60B1B03D0CC478137BD7325E

  
Welcome to JCE Security Module console commander!
Mode: Legacy LMK Variant Scheme
<log realm="jce-security-module-console" at="2025-10-22T14:46:11.922838" lifespan="60ms">
  <jce-provider/>
</log>
<log realm="jce-security-module-console" at="2025-10-22T14:46:11.951614">
  <local-master-keys>
    Loaded successfully from file: "lmk-file"
  </local-master-keys>
</log>
<log realm="jce-security-module-console" at="2025-10-22T14:46:12.090048">
  <jce-provider/>
</log>
<log realm="jce-security-module-console" at="2025-10-22T14:46:12.091408">
  <local-master-keys>
    Loaded successfully from file: "lmk-file"
  </local-master-keys>
</log>
<log realm="jce-security-module-console" at="2025-10-22T14:46:12.093115">
  <jce-provider/>
</log>
<log realm="jce-security-module-console" at="2025-10-22T14:46:12.094060">
  <local-master-keys>
    Loaded successfully from file: "lmk-file"
  </local-master-keys>
</log>
Converting Legacy Variant key to TR-31 Key Block...
--- Converting Variant Key to TR-31 Key Block ---
1. Decrypting source variant key to get the clear key...
   > Clear key obtained successfully.
2. Re-encrypting the clear key into a TR-31 Key Block...
   > TR-31 Key Block created successfully.
--- Conversion Complete ---
Conversion Successful.
  Original KCV: 9295B5
  Converted Key (TR-31 Block): B0080P0TB00E00001AD3D493E80CBAD557D04C0BC2A378BE991A1FA905A900166769CEB1BE7197BA
  Converted KCV: 9295B5


Doing the reverse process from TR-31 to variant

java org.jpos.security.jceadapter.Console -lmk lmk-file CVT tr31-to-variant 128 ZPK B0080P0TB00E00001AD3D493E80CBAD557D04C0BC2A378BE991A1FA905A900166769CEB1BE7197BA
  
  
  
Welcome to JCE Security Module console commander!
Mode: Legacy LMK Variant Scheme
<log realm="jce-security-module-console" at="2025-10-22T14:53:57.742957" lifespan="58ms">
  <jce-provider/>
</log>
<log realm="jce-security-module-console" at="2025-10-22T14:53:57.772312">
  <local-master-keys>
    Loaded successfully from file: "lmk-file"
  </local-master-keys>
</log>
<log realm="jce-security-module-console" at="2025-10-22T14:53:57.922005">
  <jce-provider/>
</log>
<log realm="jce-security-module-console" at="2025-10-22T14:53:57.923275">
  <local-master-keys>
    Loaded successfully from file: "lmk-file"
  </local-master-keys>
</log>
<log realm="jce-security-module-console" at="2025-10-22T14:53:57.924833">
  <jce-provider/>
</log>
<log realm="jce-security-module-console" at="2025-10-22T14:53:57.925739">
  <local-master-keys>
    Loaded successfully from file: "lmk-file"
  </local-master-keys>
</log>
Converting TR-31 Key Block to Legacy Variant key...
--- Converting TR-31 Key Block to Variant Key ---
1. Decrypting source TR-31 key block to get the clear key...
   > Clear key obtained successfully.
2. Re-encrypting the clear key using the legacy variant scheme...
   > Legacy variant key created successfully.
--- Conversion Complete ---
Conversion Successful.
  Original KCV: 9295B5
  Converted Key (Variant Hex): 62B3A99A60B1B03D0CC478137BD7325E
  Converted KCV: 9295B5
```
### Full Console Usage Reference

```text
Usage: Console [-options] command [commandparameters...]

Options include:
    -lmk <filename>        Specify the Local Master Keys file
    -rebuildlmk            Rebuild new Local Master Keys (WARNING: overwrites old file)
    -jce <provider class>  Specify a JCE provider
    -tr31                  Enable TR-31 key block mode (uses JSecurityModuleTR31)

Commands include:
  Legacy Mode Commands:
    GC <keyLength>
          Generate a clear key component.
    FK <keyLength> <keyType> <comp1> [<comp2>] [<comp3>]
          Form a key from components and encrypt under LMK.
    CK <keyLength> <keyType> <KEYunderLMK_Hex>
          Generate a key check value for a key encrypted under LMK.
    IK <keyLen> <keyType> <KEYunderKEK_Hex> <kekLen> <kekType> <KEKunderLMK_Hex> <KEK_KCV>
          Import a key from KEK to LMK encryption.
    KE <keyLen> <keyType> <KEYunderLMK_Hex> <KEY_KCV> <kekLen> <kekType> <KEKunderLMK_Hex> <KEK_KCV>
          Export a key from LMK to KEK encryption.

  TR-31 Mode Commands (-tr31 flag required):
    FK, GC, CK work as above but will produce/consume TR-31 blocks for KEYunderLMK.
    IKT <keyLen> <keyType> <TR31_KeyBlock> <kekLen> <kekType> <KEKunderLMK_Block> <KEK_KCV_Hex>
          Import a key from a TR-31 key block.
    KET <keyLen> <keyType> <KEYunderLMK_Block> <KEY_KCV_Hex> <kekLen> <kekType> <KEKunderLMK_Block> <KEK_KCV_Hex>
          Export a key from LMK into a new TR-31 key block.

  Interoperability Commands:
    CVT <direction> <keyLen> <keyType> <sourceKeyData>
          Convert a key between variant and TR-31 formats.
          <direction> can be 'variant-to-tr31' or 'tr31-to-variant'.
          <sourceKeyData> is a hex string for variant, or a TR-31 block (in quotes) for TR-31.
```

## 5. Interoperability: Converting Between Variant and TR-31 Formats

For environments that need to support both the legacy LMK variant scheme and the modern TR-31 standard, a new utility class, `KeyConverter`, has been introduced. This class provides a bridge between `JCESecurityModule` and `JSecurityModuleTR31`, allowing for seamless conversion of keys from one format to the other.

This is particularly useful for:
*   Migrating an existing key database from the variant format to TR-31.
*   Interacting with external systems that only support one of the two formats.

### How It Works: The "Decrypt-to-Clear, Re-encrypt" Pattern

The conversion process is straightforward and secure. It uses the clear key as a trusted intermediate state:

1.  **Decrypt**: The `KeyConverter` takes the source `SecureDESKey` and uses the corresponding security module (e.g., `JCESecurityModule` for a variant key) to decrypt it to a clear `java.security.Key` object.
2.  **Re-encrypt**: It then passes this clear key to the destination security module (e.g., `JSecurityModuleTR31`), which re-encrypts it into the target format.

### The Importance of Key Type Preservation

The `KeyConverter` correctly handles the key's attributes (like "ZPK", "ZMK", etc.) because it preserves the metadata stored in the original `SecureDESKey` object. This is critical for security and correctness:

*   For **`JCESecurityModule`**, the key type (e.g., "ZPK") determines which LMK variant pair is used for the cryptographic operation.
*   For **`JSecurityModuleTR31`**, the key type is mapped to a mandatory **TR-31 Key Usage** attribute (e.g., `P0` for PIN Encryption), which is embedded in the key block header.

By faithfully transferring the key type, the converter ensures that a **Zone PIN Key remains a Zone PIN Key** after conversion, with all its associated security rules and attributes intact.

### `KeyConverter` Example Usage

The following is a complete, runnable example demonstrating how to initialize both security modules and use the `KeyConverter` to translate keys between the two formats.

```java
package org.jpos.security.jceadapter;

import org.jpos.core.SimpleConfiguration;
import org.jpos.iso.ISOUtil;
import org.jpos.security.SMAdapter;
import org.jpos.security.SecureDESKey;
import org.jpos.util.Logger;
import org.jpos.util.SimpleLogListener;

import java.nio.charset.StandardCharsets;
import java.util.Properties;

public class KeyConversionExample {

    public static void main(String[] args) throws Exception {
        // --- 1. Setup Logging ---
        Logger logger = new Logger();
        logger.addListener(new SimpleLogListener(System.out));

        // --- 2. Setup Legacy Variant Security Module ---
        JCESecurityModule variantModule = new JCESecurityModule();
        Properties variantProps = new Properties();
        // IMPORTANT: Update this path to your LMK file
        variantProps.setProperty("lmk", "path/to/your/lmk-file");
        variantModule.setConfiguration(new SimpleConfiguration(variantProps));
        variantModule.setLogger(logger, "variant-sm");
        System.out.println("Legacy Variant Security Module initialized.");

        // --- 3. Setup TR-31 Security Module ---
        JSecurityModuleTR31 tr31Module = new JSecurityModuleTR31();
        Properties tr31Props = new Properties();
        // NOTE: For this example, we use the same LMK file, which must contain the KBPKs.
        tr31Props.setProperty("lmk", "path/to/your/lmk-file");
        tr31Module.setConfiguration(new SimpleConfiguration(tr31Props));
        tr31Module.setLogger(logger, "tr31-sm");
        System.out.println("TR-31 Security Module initialized.");
        System.out.println("\n--------------------------------------------------\n");

        // --- 4. Create the Converter ---
        KeyConverter converter = new KeyConverter(variantModule, tr31Module);

        // =================================================================
        // SCENARIO 1: Convert a legacy Variant Key TO a TR-31 Key Block
        // =================================================================
        System.out.println("### SCENARIO 1: Convert Variant -> TR-31 ###\n");
        // Generate a ZPK using the legacy module
        SecureDESKey zpkVariant = variantModule.generateKey(SMAdapter.LENGTH_DES3_2KEY, "ZPK");

        System.out.println("Original Variant ZPK:");
        System.out.println("  > KCV: " + ISOUtil.hexString(zpkVariant.getKeyCheckValue()));
        System.out.println("  > Encrypted Bytes (Hex): " + ISOUtil.hexString(zpkVariant.getKeyBytes()));
        System.out.println("  > Encrypted Bytes Length: " + zpkVariant.getKeyBytes().length);
        System.out.println();

        // Perform the conversion
        SecureDESKey zpkTR31 = converter.convertVariantToTR31(zpkVariant);

        System.out.println("\nConverted TR-31 ZPK:");
        System.out.println("  > KCV: " + ISOUtil.hexString(zpkTR31.getKeyCheckValue()));
        // The encrypted bytes are now the ASCII string of the key block
        System.out.println("  > Key Block: " + new String(zpkTR31.getKeyBytes(), StandardCharsets.US_ASCII));
        System.out.println("  > Key Block Length: " + zpkTR31.getKeyBytes().length);
        System.out.println();

        // Verification: The Key Check Value (KCV) should be identical.
        assert ISOUtil.hexString(zpkVariant.getKeyCheckValue()).equals(ISOUtil.hexString(zpkTR31.getKeyCheckValue()));
        System.out.println("✅ Verification PASSED: KCVs match.\n");
        System.out.println("--------------------------------------------------\n");

        // =================================================================
        // SCENARIO 2: Convert a TR-31 Key Block TO a legacy Variant Key
        // =================================================================
        System.out.println("### SCENARIO 2: Convert TR-31 -> Variant ###\n");

        // Generate a BDK using the TR-31 module
        SecureDESKey bdkTR31 = tr31Module.generateKey(SMAdapter.LENGTH_DES3_2KEY, "BDK");
        System.out.println("Original TR-31 BDK:");
        System.out.println("  > KCV: " + ISOUtil.hexString(bdkTR31.getKeyCheckValue()));
        System.out.println("  > Key Block: " + new String(bdkTR31.getKeyBytes(), StandardCharsets.US_ASCII));
        System.out.println("  > Key Block Length: " + bdkTR31.getKeyBytes().length);
        System.out.println();

        // Perform the conversion
        SecureDESKey bdkVariant = converter.convertTR31ToVariant(bdkTR31);

        System.out.println("\nConverted Variant BDK:");
        System.out.println("  > KCV: " + ISOUtil.hexString(bdkVariant.getKeyCheckValue()));
        System.out.println("  > Encrypted Bytes (Hex): " + ISOUtil.hexString(bdkVariant.getKeyBytes()));
        System.out.println("  > Encrypted Bytes Length: " + bdkVariant.getKeyBytes().length);
        System.out.println();

        // Verification: The KCV should be identical.
        assert ISOUtil.hexString(bdkTR31.getKeyCheckValue()).equals(ISOUtil.hexString(bdkVariant.getKeyCheckValue()));
        System.out.println("✅ Verification PASSED: KCVs match.");
    }
}
```