rule pwd_protected_pdf_fake_document_1
{
    meta:
        author = "kyle eaton"
        description = "password protected PDF matching several observed lures. Rule is looking at a few of the object nubmer/object type pairs that we saw consistent across the samples. "
        feed_tier = "core"
    strings:
        $header = {25 50 44 46 2d 31 2e}
        $s1 = {31 33 20 30 20 6F 62 6A 0A 3C 3C 20 20 2F 54 79 70 65 20 2F 43 61 74 61 6C 6F 67} // object 13 is type catalog
        $s2 = {35 20 30 20 6F 62 6A 0A 3C 3C 2F 54 79 70 65 20 2F 46 6F 6E 74} // object 5 is type font
        $s3 = {36 20 30 20 6F 62 6A 0A 3C 3C 2F 54 79 70 65 20 2F 41 6E 6E 6F 74 20 2F 53 75 62 74 79 70 65 20 2F 4C 69 6E 6B 20 2F 52 65 63 74 } // object 6 is link annot with rect
        $s4 = {37 20 30 20 6F 62 6A 0A 3C 3C 2F 54 79 70 65 20 2F 41 6E 6E 6F 74 20 2F 53 75 62 74 79 70 65 20 2F 4C 69 6E 6B } // obj 7 is link annot with rect.
    condition:
        $header at 0
        and all of ($s*)
}

rule w9_pdf_01 {
    meta:
        author = "kyle eaton"
        date = "2026-01-23"
        updated = "2026-03-10"
        description = "matching PDF observed in fake w9/invoice campaigns. Focusing on some of the object values found in the w9 lures, as well as some of the embedded images."
        feed_tier = "core"
    strings:
        $header = {25 50 44 46 2D 31 2E}
        $lw_01 = {2F 4C 57 20 31 2E 35 32 36 39 39 39 39 35 0A 2F 4D 4C 20 31 30}
        $lw_02 = {2F 4C 57 20 2E 37 36 33 30 30 30 30 31 0A 2F 4D 4C 20 31 30}
        $lw_03 = {2F 4C 57 20 31 2E 31 34 34 39 39 39 39 38 0A 2F 4D 4C 20 31 30}
        $jpg_blue_signature = {00 00 33 A3 42 55 DF 24 13 94 9E CA 29 B7 8C EC 8B 0A 3F 27 2A C9 73 4D 28 26 BE 9B B3 DE D6 E5 49 C9 7C 52 C7 C0 CA B5 B5 A7 51 0F 26 D1 5F 2A C0 5B}
        $jpg_w9_form = {8A B4 B4 3F F8 FE 4F A1 FE 55 9B 57 F4 33 FF 00 13 25 1E C7 F9 50 07 51 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01 45 14 50 01}
    condition:
        $header at 0
        and (
            any of ($lw_*)
            or any of ($jpg_*)
        )
}

rule w9_pdf_IDs {
    meta:
        author = "kyle eaton"
        date = "2026-03-12"
        description = "matching PDF ID values from a few malicious/fake w9 documents." 
        feed_tier = "core"
    strings:
        $header = {25 50 44 46 2D 31 2E}
        $id1 = {5B 3C 33 34 39 31 30 37 35 38 46 39 38 32 31 46 37 32 33 46 41 34 30 30 39 38 46 41 30 34 36 35 36 42 3E 20 3C 33 34 39 31 30 37 35 38 46 39 38 32 31 46 37 32 33 46 41 34 30 30 39 38 46 41 30 34 36 35 36 42 3E 5D}
        $id2 = {5B 3C 38 65 61 37 33 35 61 36 33 33 61 30 30 35 36 38 32 66 31 32 33 62 61 36 63 61 36 36 61 38 34 63 3E 3C 38 65 61 37 33 35 61 36 33 33 61 30 30 35 36 38 32 66 31 32 33 62 61 36 63 61 36 36 61 38 34 63 3E 5D}
    condition:
        $header at 0
        and any of ($id*)
}

rule w9_pdf_images {
    meta:
        author      = "kyle eaton"
        date        = "2026-05-12"
        description = "pdfs with images associated with FAKE w9s and invoices, often the signatures or fake company logos"
        feed_tier = "core"
    strings:
        $header           = { 25 50 44 46 2D 31 2E }
        $jpg_signature_01 = { 60 1E 46 70 7A 8A 00 D5 A2 8A 28 00 A2 8A 28 00 A2 8A 28 00 A8 16 EA D5 EE 1E D1 25 46 9A 30 0B 46 }
        $jpg_signature_02 = { B7 D2 2E 00 3D EB E0 AF FC 15 F3 F6 EB F8 DF F0 8F E1 97 C6 BF 86 9F F0 45 5F DA 83 E2 07 C2 4F }
    condition:
        $header at 0
        and any of ($jpg_*)
}

rule w9_pdf_fonts {
    meta:
        author      = "kyle eaton"
        date        = "2026-05-12"
        description = "PDFs with specific fonts (based on type/length), as observed in fake w9 messages"
        feed_tier = "core"
    strings:
        $header     = { 25 50 44 46 2D 31 2E }
        $font_17_01 = { 2F 4C 65 6E 67 74 68 20 36 36 34 0A 2F 53 75 62 74 79 70 65 20 2F 54 79 70 65 31 43 }
        $font_17_02 = { 2F 4C 65 6E 67 74 68 20 32 31 32 33 0A 2F 53 75 62 74 79 70 65 20 2F 54 79 70 65 31 43 }
        $font_17_03 = { 2F 4C 65 6E 67 74 68 20 34 37 39 31 0A 2F 53 75 62 74 79 70 65 20 2F 54 79 70 65 31 43 }
        $font_16_01 = { 2F 4C 65 6E 67 74 68 20 34 36 39 34 2F 53 75 62 74 79 70 65 2F 54 79 70 65 31 43 }
        $font_16_02 = { 2F 4C 65 6E 67 74 68 20 36 36 33 2F 53 75 62 74 79 70 65 2F 54 79 70 65 31 43 }
        $font_16_03 = { 2F 4C 65 6E 67 74 68 20 32 31 31 31 2F 53 75 62 74 79 70 65 2F 54 79 70 65 31 43 }
    condition:
        $header at 0
        and (all of ($font_17_*) or all of ($font_16_*))
}

rule invoice_pdf_01 {
    meta:
        author = "kyle eaton"
        date = "2026-01-23"
        description = "matching PDF observed in fake w9/invoice campaigns. This focuses on the images found in some of the invoice lures."
        feed_tier = "core"
    strings:
        $header = {25 50 44 46 2D 31 2E}
        $jpg_jump_logo_dots = {ffc00011080062006b03011100021101031101ffc401a20000010501010101010100000000000000000102030405060708090a0b100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9fa0100030101010101010101010000000000000102030405060708090a0b1100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00fb2a801a7ad00148635dd5177310aa3a9270055589b90c57b69348522ba85d8750ae0d3b315c9cfd718a929115c5c43026e9a448d47766c53b0362db5c433a6e8658e41eaad9a2c24ee4a7839ebed486567bfb28e6f2}
        $jpg_jump_page_break = {ffc00011080004034f03011100021101031101ffc401a20000010501010101010100000000000000000102030405060708090a0b100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9fa0100030101010101010101010000000000000102030405060708090a0b1100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00fb09ad7314b1fda2e0798dbb707e57d87a0a007f93fbff0037cd97ee6dd9bbe5fae3d680182d711471fda2e0ec6ddb8bf2dec4f71400a6df2d31f3a61e68c6037dcff77d28014418684f9d31f28631bb87ff007bd680}
        $jpg_jump_logo_geo = {ffc0001108007e008403011100021101031101ffc401a20000010501010101010100000000000000000102030405060708090a0b100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9fa0100030101010101010101010000000000000102030405060708090a0b1100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00fb2a800a002800a002800a002800a002800a002800a002800a002800a002800a002800a002800a002800a002800a002800a0028029eaba9586976a6e750ba8ede21ddcf5f603b9a00f34d7fe23dc5fea10d8e8a8d6d6}
    condition:
        $header at 0
        and any of ($jpg_*) 
}

rule view_document_pdf_characteristics
{
    meta:
        author = "kyle eaton"
        description = "PDF contains generic lure image characteristics. 'VIEW DOCUMENT HERE' with blurred document image present."
        feed_tier = "core"
    strings:
        $header = {25 50 44 46 2D 31 2E}
        $image_w = "/Width 1200"
        $image_h = "/Height 1067"
        $uri = "/URI"
        $mb = "/MediaBox [0 0 612 792]"
        $prod = "/Producer"
    condition:
        $header at 0
        and $mb
        and $prod
        and $uri
        and @image_h == @image_w + 12

}

rule pdf_suspicious_image_001
{
    meta:
        author = "kyle eaton"
        description = "PDF contains a suspicious 'confidential' notice image observed in phishing campaigns."
        feed_tier = "core"
    strings:
        $header = {25 50 44 46 2d 31 2e}
        $jpg_confidential_notice = {ffc00011080052026f03012200021101031101ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00eef59bdbdb148e5b78e078de58e2c48c4105dc2e78edc8aad2eb8f63a8cb6f7e836476f1cacd023305dcce0927d30abfad69dfd9a5f42913b32849639415f5460c07e62abdee9115e3de33c8ebf6a81606c6380a58e4}
        $jpg_pinkish_lure = {ffc00011080182039a03012200021101031101ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc400b5100002010303020403050504040000017d01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9faffc4001f0100030101010101010101010000000000000102030405060708090a0bffc400b51100020102040403040705040400010277000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9bac2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9faffda000c03010002110311003f00e7e8 [ 344 ] 7a00326b7347f0d4f7b17daef241696639323f048f6abb2ebfa668ea60d0ed11e41c1b990673f4a2e62eaebcb057653b2f096a7708249c25a45fde98e0fe5564e95e19b0e2f7557b871d5211c7e95857da9df6a0}
    condition:
        $header at 0
        and any of ($jpg*)
}

rule rmm_pdf_lure {
    meta:
        authors = "kyle eaton, mark morris"
        date = "2026-03-18"
        description = "matching PDFs with specific left and right rect values - seen in RMM delivery documents"
        feed_tier = "core"
    strings:
        $header = {25 50 44 46 2D 31 2E}
        $link1 = {2f 52 65 63 74 20 5b 31 37 34 2e 37 35 [5-8] 32 31 36 2e 37 35}
    condition:
        $header at 0 and
        $link1
}

rule SAI_Global_ISO9001_Logo_PDF_Fuzzy                                                                                                                                    
{                                                                                                                                                                       
   meta:
       author = "brandon murphy"
       date = "2026-04-09"
       description = "fuzzy detection of SAI Global ISO 9001 logo variants in PDFs (re-encoded, resized)"
       feed_tier = "core"

  strings:
        // PDF markers
        $pdf_header   = "%PDF"
        $is_image     = "/Subtype /Image"
        $is_jpeg      = "/Filter /DCTDecode"

        // JPEG quantization table — shorter anchor (16 bytes from luma QT)
        // This specific sequence of QT values is rare and survives minor edits
        $qt_anchor = {
            14 14 14 14 15 14 17 19
            19 17 1F 22 1E 22 1F 2E
        }

        // SOF progressive marker with 1024x768
        $sof_1024x768 = { FF C2 00 11 08 03 00 04 00 }

        // Alternate: SOF baseline with 1024x768
        $sof_baseline = { FF C0 00 11 08 03 00 04 00 }

        // Unique scan-data byte patterns (mid-stream anchors)
        // From ~25% into the JPEG scan data
        $scan_mid1 = { 14 20 31 41 51 53 60 71 15 40 52 72 22 33 34 35 }
        // From ~50% into the JPEG scan data
        $scan_mid2 = { E6 0F 4A FA F9 6D 97 45 75 C8 69 DD 9D 8B 31 CC }

    condition:
        $pdf_header at 0 and
        $is_image and $is_jpeg and
        (
            // High confidence: QT match + dimensions
            ($qt_anchor and ($sof_1024x768 or $sof_baseline))
            or
            // Medium confidence: QT match + scan data anchor
            ($qt_anchor and ($scan_mid1 or $scan_mid2))
        )
}

rule pdf_eof_md5_hash
{
    meta:
        author      = "brandon murphy"
        date        = "2026-09-09"
        description = "PDF with a 32-char hex hash appended as a PDF comment after %%EOF and at the end of the file"
        feed_tier = "core"

    strings:
        $header   = { 25 50 44 46 2D }
        $eof_hash = /%%EOF\s{0,4}%[0-9a-f]{32}\s{0,4}$/

    condition:
        $header at 0
        and $eof_hash in (filesize - 50..filesize)
}

rule pdf_jsfck_ratio {
    meta:
        author      = "kyle eaton"
        date        = "04.13.2026"
        description = "matching PDFs which contain JS objects which have a high ratio (40%) of characters used in jsf-ck obfuscation "
        feed_tier = "core"
    strings:
        $header   = { 25 50 44 46 2D 31 2E }
        $js       = "/JS"
        $a        = "["
        $b        = "]"
        $c        = "+"
        $d        = "{"
        $e        = "}"
        $js_regex = /\/JS\s+?\((.*?)\)\s+?.*?>>/s
    condition:
        $header at 0
        and all of them
        and for any i in (1..#js_regex): (
            ((#a in (@js_regex[i]..@js_regex[i] + !js_regex) + #b in (@js_regex[i]..@js_regex[i] + !js_regex) + #c in (@js_regex[i]..@js_regex[i] + !js_regex) + #d in (@js_regex[i]..@js_regex[i] + !js_regex) + #e in (@js_regex[i]..@js_regex[i] + !js_regex) * 1.0) \ !js_regex * 100) > 40

        )
}

rule pdf_jsfck_strings {
    meta:
        author      = "kyle eaton"
        date        = "04.13.2026"
        description = "matching PDFs which contain JS objects using jsf-ck obfuscation."
        feed_tier = "core"
    strings:
        $header   = { 25 50 44 46 2D 31 2E }
        $js_regex = /\/JS\s+?\((.*?)\)\s+?.*?>>/s
        $jsf01    = "({}+[])"
        $jsf02    = "(!+[]/+[]+[])"
        $jsf03    = "[][[]]"
        $jsf04    = "+[![]]"
        $jsf05    = "+[]"
        $jsf06    = "+!+[]"
        $jsf07    = "!+[]+!+[]"
        $jsf08    = "[[+!+[]]]"
    condition:
        $header at 0
        and $js_regex
        and for any i in (1..#js_regex): (
            any of ($jsf*) in (@js_regex[i]..@js_regex[i] + !js_regex)
        )
}

rule pdf_acro_js_functions {
    meta:
        author      = "kyle eaton"
        date        = "04.13.2026"
		description = "matching PDFs which use JS to load content from other objects with in the PDF OR pdfs that use exploited functions that we've observed used maliciously."
		feed_tier = "core"
	strings:
		$header      = { 25 50 44 46 2D 31 2E }
		$js_regex    = /\/JS\s+?\((.*?)\)\s+?.*?>>/s
		$acro_1      = "SOAP"
		$acro_2      = "util"
		$getField    = "getField"
		$fancy_b64_1 = "FORmFuY3lBbGVydEltcGwo"
		$fancy_b64_2 = "QU5GYW5jeUFsZXJ0SW1wbC"
		$fancy_b64_3 = "BTkZhbmN5QWxlcnRJbXBsK"
	condition:
		$header at 0
		and $js_regex
		and for any i in (1..#js_regex): (
			(
				any of ($acro_*) in (@js_regex[i]..@js_regex[i] + !js_regex)
				and $getField in (@js_regex[i]..@js_regex[i] + !js_regex))
			or (
				any of ($fancy_b64_*) in (@js_regex[i]..@js_regex[i] + !js_regex)
			)
		)
}

rule pdf_b64_js_var_eval {
	meta:
		author      = "kyle eaton"
		date        = "04.13.2026"
		description = "matching pdfs with base64 encoded javascript that either start with var, or include the eval string."
		feed_tier = "core"
	strings:
		$header        = { 25 50 44 46 2D 31 2E }
		$b64_var_start = " /V /dmFyI"
		$eval_b64_1    = "ZXZhbC"
		$eval_b64_2    = "V2YWwo"
		$eval_b64_3    = "ldmFsK"
	condition:
		$header at 0
		and $b64_var_start
		and any of ($eval_b64_*)
}

rule pdf_cve_2026_34621_observed_lures {
	meta:
		author      = "kyle eaton"
		date        = "04.14.2026"
		description = "matches the lures in the PDFs observed exploiting CVE-2026-34621."
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$img_1  = { ff c0 00 11 08 03 18 02 64 03 01 22 00 02 11 01 03 11 01 ff c4 00 1f 00 00 01 05 01 01 01 01 01 01 00 00 00 00 00 00 00 00 01 02 03 04 05 06 07 08 09 0a 0b ff c4 00 b5 10 00 02 01 03 03 02 04 03 05 05 04 04 00 00 01 7d 01 02 03 00 04 11 05 12 21 31 41 06 13 51 61 07 22 71 14 32 81 91 a1 08 23 42 b1 c1 15 52 d1 f0 24 33 62 72 82 09 0a 16 17 18 19 1a 25 26 27 28 29 2a 34 35 36 37 38 39 3a 43 44 45 46 47 48 49 4a 53 54 55 56 57 58 59 5a 63 64 65 66 67 68 69 6a 73 74 75 76 77 78 79 7a 83 84 85 86 87 88 89 8a 92 93 94 95 96 97 98 99 9a a2 a3 a4 a5 a6 a7 a8 a9 aa b2 b3 b4 b5 b6 b7 b8 b9 ba c2 c3 c4 c5 c6 c7 c8 c9 ca d2 d3 d4 d5 d6 d7 d8 d9 da e1 e2 e3 e4 e5 e6 e7 e8 e9 ea f1 f2 f3 f4 f5 f6 f7 f8 f9 fa ff c4 00 1f 01 00 03 01 01 01 01 01 01 01 01 01 00 00 00 00 00 00 01 02 03 04 05 06 07 08 09 0a 0b ff c4 00 b5 11 00 02 01 02 04 04 03 04 07 05 04 04 00 01 02 77 00 01 02 03 11 04 05 21 31 06 12 41 51 07 61 71 13 22 32 81 08 14 42 91 a1 b1 c1 09 23 33 52 f0 15 62 72 d1 0a 16 24 34 e1 25 f1 17 18 19 1a 26 27 28 29 2a 35 36 37 38 39 3a 43 44 45 46 47 48 49 4a 53 54 55 56 57 58 59 5a 63 64 65 66 67 68 69 6a 73 74 75 76 77 78 79 7a 82 83 84 85 86 87 88 89 8a 92 93 94 95 96 97 98 99 9a a2 a3 a4 a5 a6 a7 a8 a9 aa b2 b3 b4 b5 b6 b7 b8 b9 ba c2 c3 c4 c5 c6 c7 c8 c9 ca d2 d3 d4 d5 d6 d7 d8 d9 da e2 e3 e4 e5 e6 e7 e8 e9 ea f2 f3 f4 f5 f6 f7 f8 f9 fa ff da 00 0c 03 01 00 02 11 03 11 00 3f 00 f7 fa [1328] 0f 5a 3e d0 3d 68 02 cd 15 5b ed 03 d6 8f b4 0f 5a 00 b3 45 56 fb 40 f5 a3 ed 03 d6 80 2c d1 55 be d0 3d 68 fb 40 f5 a0 0b 34 55 6f b4 0f 5a 3e d0 3d 68 02 cd 15 5b ed 03 d6 8f b4 0f 5a 00 b3 45 56 fb 40 f5 a3 ed 03 d6 80 2c d1 55 be d0 3d 68 fb 40 f5 }
		$img_2  = { ff c2 00 0b 08 05 59 0b a9 01 01 11 00 ff c4 00 1c 00 01 00 02 03 01 01 01 00 00 00 00 00 00 00 00 00 00 05 07 03 04 06 02 01 08 ff da 00 08 01 01 00 00 00 01 ec 2f [5400] 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 02 86 be 40 00 00 00 00 00 ae 79 38 cb 4a b5 b1 3b 92 96 9f c3 5e dc d5 6f 19 da d8 fc 0f 35 1f d6 ec c1 6f 5a 55 4e c7 7d c6 f6 fc f7 21 bf 9e 52 cf a5 2e fe 27 97 d4 d4 ec b5 bc ce 57 3e 71 6d }
		$img_3  = { ff c0 00 11 08 03 18 02 64 03 01 22 00 02 11 01 03 11 01 ff c4 00 1f 00 00 01 05 01 01 01 01 01 01 00 00 00 00 00 00 00 00 01 02 03 04 05 06 07 08 09 0a 0b ff c4 00 b5 10 00 02 01 03 03 02 04 03 05 05 04 04 00 00 01 7d 01 02 03 00 04 11 05 12 21 31 41 06 13 51 61 07 22 71 14 32 81 91 a1 08 23 42 b1 c1 15 52 d1 f0 24 33 62 72 82 09 0a 16 17 18 19 1a 25 26 27 28 29 2a 34 35 36 37 38 39 3a 43 44 45 46 47 48 49 4a 53 54 55 56 57 58 59 5a 63 64 65 66 67 68 69 6a 73 74 75 76 77 78 79 7a 83 84 85 86 87 88 89 8a 92 93 94 95 96 97 98 99 9a a2 a3 a4 a5 a6 a7 a8 a9 aa b2 b3 b4 b5 b6 b7 b8 b9 ba c2 c3 c4 c5 c6 c7 c8 c9 ca d2 d3 d4 d5 d6 d7 d8 d9 da e1 e2 e3 e4 e5 e6 e7 e8 e9 ea f1 f2 f3 f4 f5 f6 f7 f8 f9 fa ff c4 00 1f 01 00 03 01 01 01 01 01 01 01 01 01 00 00 00 00 00 00 01 02 03 04 05 06 07 08 09 0a 0b ff c4 00 b5 11 00 02 01 02 04 04 03 04 07 05 04 04 00 01 02 77 00 01 02 03 11 04 05 21 31 06 12 41 51 07 61 71 13 22 32 81 08 14 42 91 a1 b1 c1 09 23 33 52 f0 15 62 72 d1 0a 16 24 34 e1 25 f1 17 18 19 1a 26 27 28 29 2a 35 36 37 38 39 3a 43 44 45 46 47 48 49 4a 53 54 55 56 57 58 59 5a 63 64 65 66 67 68 69 6a 73 74 75 76 77 78 79 7a 82 83 84 85 86 87 88 89 8a 92 93 94 95 96 97 98 99 9a a2 a3 a4 a5 a6 a7 a8 a9 aa b2 b3 b4 b5 b6 b7 b8 b9 ba c2 c3 c4 c5 c6 c7 c8 c9 ca d2 d3 d4 d5 d6 d7 d8 d9 da e2 e3 e4 e5 e6 e7 e8 e9 ea f2 f3 f4 f5 f6 f7 f8 f9 fa ff da 00 0c 03 01 00 02 11 03 11 00 3f 00 f7 fa [936] 28 a6 97 02 80 1d 45 47 e6 af ad 2f 98 a7 bd 00 3e 8a 6e f1 49 e6 2f ad 00 3e 8a 67 98 be b4 79 82 80 1f 45 33 cc 1e b4 9e 72 fa d0 04 94 54 7e 6a fa d2 f9 8b eb 40 0f a2 99 e6 0f 5a 3c c1 eb 40 0f a2 99 e6 2f ad 1e 62 fa d0 03 e8 a6 79 ab eb 47 98 28 }
	condition:
		$header at 0 and any of ($img_*)
}

rule enc_pdf_image_sizes {
	meta:
		author      = "kyle eaton"
		date        = "2026-05-26"
		description = "matches PDF image sizes that correlate with the images used in an encrypted PDF lure"
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$img1   = { 2F 49 6D 61 67 65 20 2F 57 69 64 74 68 20 32 30 32 20 2F 48 65 69 67 68 74 20 32 34 36 }
		$img2   = { 2F 49 6D 61 67 65 20 2F 57 69 64 74 68 20 31 32 33 20 2F 48 65 69 67 68 74 20 33 32 }
	condition:
		$header at 0
		and all of ($img*)
		and @img1 < @img2
}

rule w9_pdf_service_agreement_img_objects {
	meta:
		author      = "kyle eaton"
		date        = "2026-05-27"
		description = "matching the observed service agreements used in a subset of w9 pdfs"
		feed_tier = "core"
	strings:
		$header             = { 25 50 44 46 2D 31 2E }
		$image_object       = { 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 35 37 32 0A 2F 48 65 69 67 68 74 20 31 35 35 0A }
		$image_stream_bytes = { 8B 1C 37 2A FA CE 08 E2 11 51 EB 0E }
	condition:
		$header at 0
		and all of them
}

rule adobe_sign_lure_banner_images {
	meta:
		author      = "brandon murphy"
		date        = "2026-06-01"
		description = "mathces on observed width/height of abused adobe sign header/footer in a PDF"
		feed_tier = "core"
    strings:
        $hdr = /\/Subtype[ ]?\/Image[^>]{0,80}\/Width[ ]?(1119|1120|1121)[ ]?\/Height[ ]?(372|373|374)/
        $ftr = /\/Subtype[ ]?\/Image[^>]{0,80}\/Width[ ]?(1063|1064|1065)[ ]?\/Height[ ]?(340|341|342)/
    condition:
        uint32(0) == 0x46445025 and  // "%PDF"
        $hdr and $ftr
}

rule pdf_lure_image_blurry {
	meta:
		author      = "kyle eaton"
		date        = "2026-06-02"
		description = "Matches the image lure within some PDF phishing documents."
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$img_01 = { A0 02 8A 28 CD 00 14 51 9A 33 40 05 14 66 93 34 00 B4 52 66 8C D0 02 D1 49 9A 33 40 0B 45 19 A3 34 00 51 46 68 A0 02 8A 28 A0 02 8A 28 A0 02 8A }
	condition:
		$header at 0
		and $img_01
}

rule pdf_eCheckLure_format {
	meta:
		author      = "kyle eaton"
		date        = "2026-06-03"
		description = "Matching patterns used in the eCheckRun lures, including link rects and text content."
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$rect1   = { 2F 54 79 70 65 20 2F 41 6E 6E 6F 74 0A 2F 53 75 62 74 79 70 65 20 2F 4C 69 6E 6B 0A 2F 52 65 63 74 20 5B 20 32 30 36 2E 32 35 20 33 39 34 2E 32 35 20 33 38 38 2E 35 20 34 33 39 2E 32 35 20 5D 0A }
		$rect2   = { 2F 52 65 63 74 20 5B 20 34 34 2E 32 35 20 35 36 30 2E 37 35 20 32 36 34 2E 37 35 20 35 39 32 2E 32 35 20 5D }
		$t1  = { 5B 3C 30 30 35 32 3E 20 3C 30 30 36 35 3E 20 3C 30 30 37 36 3E 20 3C 30 30 36 39 3E 20 3C 30 30 37 37 3E 20 3C 30 30 32 30 3E 20 3C 30 30 34 44 3E 20 3C 30 30 37 33 3E 20 3C 30 30 36 31 3E 20 3C 30 30 36 37 3E 20 5D }
		$t2  = { 5B 3C 30 30 34 46 3E 20 3C 30 30 37 30 3E 20 3C 30 30 36 35 3E 20 3C 30 30 36 45 3E 20 3C 30 30 32 30 3E 20 3C 30 30 35 33 3E 20 3C 30 30 36 33 3E 20 3C 30 30 37 35 3E 20 3C 30 30 37 32 3E 20 3C 30 30 35 30 3E 20 3C 30 30 36 31 3E 20 3C 30 30 37 39 3E 20 3C 30 30 36 44 3E 20 3C 30 30 37 34 3E 20 3C 30 30 34 45 3E 20 3C 30 30 36 46 3E 20 3C 30 30 36 39 3E 20 5D }
	condition:
		$header at 0
		and ($rect1 or $rect2 or $t1 or $t2)
}

rule pdf_encrypted_cred_phish_001 {
	meta:
		author      = "kyle eaton"
		date        = "2026-06-04"
		description = "Matching the image size and other parameters for an encrypted PDF leading to cred phishing."
		feed_tier = "core"
	strings:
		$header   = { 25 50 44 46 2D 31 2E }
		$img_size = { 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 31 30 31 38 0A 2F 48 65 69 67 68 74 20 31 31 32 32 }
	condition:
		$header at 0
		and $img_size
}

rule pdf_fake_invoice_image_font_sizes {
	meta:
		author      = "kyle eaton"
		date        = "06.08.2026"
		description = "matches pdfs with specific image width/height values and font width array"
		feed_tier = "core"
	strings:
		$header           = { 25 50 44 46 2D 31 2E }
		$font_width_array = { 5B 20 32 37 38 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 33 33 33 20 30 20 30 20 35 35 36 20 35 35 36 20 35 35 36 20 35 35 36 20 35 35 36 20 35 35 36 20 35 35 36 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 37 32 32 20 37 32 32 20 37 32 32 20 37 32 32 20 36 36 37 20 36 31 31 20 30 20 30 20 32 37 38 20 30 20 37 32 32 20 30 20 38 33 33 20 37 32 32 20 37 37 38 20 36 36 37 20 30 20 37 32 32 20 36 36 37 20 36 31 31 20 37 32 32 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 30 20 35 35 36 20 30 20 30 20 36 31 31 20 35 35 36 20 30 20 36 31 31 20 36 31 31 20 32 37 38 20 30 20 35 35 36 20 32 37 38 20 30 20 36 31 31 20 36 31 31 20 30 20 30 20 33 38 39 20 35 35 36 20 33 33 33 20 36 31 31 5D }
		$image_size       = { 2F 54 79 70 65 2F 58 4F 62 6A 65 63 74 2F 53 75 62 74 79 70 65 2F 49 6D 61 67 65 2F 57 69 64 74 68 20 34 38 39 2F 48 65 69 67 68 74 20 31 34 31 }
	condition:
		$header at 0
		and $font_width_array and $image_size
}

rule fake_invoice_pdf_images_01 {
	meta:
		author      = "kyle eaton"
		date        = "2026-06-15"
		description = "matches PDFs with a specific email icon as part of the lure."
		feed_tier = "core"
	strings:
		$header    = { 25 50 44 46 2D 31 2E }
		$email_jpg = { 00 00 00 00 00 02 39 DA 7E D0 F5 8E 8A FE DD 05 86 2B 9D 8D 70 8B 5A D9 9E D7 44 E5 E5 33 11 8E }
	condition:
		$header at 0 and
		$email_jpg
}

rule fake_invoice_pdf_structure_01 {
	meta:
		author      = "kyle eaton"
		date        = "2026-06-15"
		description = "matches PDFs with a specific link sizes and structure overlaps."
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$rect1  = { 2F 52 65 63 74 20 5B 33 34 37 2E 32 32 30 35 20 31 39 39 2E 35 36 38 37 20 35 31 34 2E 34 31 33 30 20 32 33 34 2E 31 37 39 37 5D }
	condition:
		$header at 0 and
		$rect1
}

rule w9_c001_signatures {
	meta:
		author      = "kyle eaton"
		date        = "2026-06-24"
		description = "matching re-used signature bytes observed in multiple fake w9 documents"
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$sig1   = { 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 32 39 31 0A 2F 48 65 69 67 68 74 20 31 33 38 0A 2F 43 6F 6C 6F 72 53 70 61 63 65 20 2F 44 65 76 69 63 65 47 72 61 79 0A 2F 42 69 74 73 50 65 72 43 6F 6D 70 6F 6E 65 6E 74 20 38 0A 2F 46 69 6C 74 65 72 20 2F 46 6C 61 74 65 44 65 63 6F 64 65 0A 2F 4C 65 6E 67 74 68 20 32 31 31 30 3E 3E 20 73 74 72 65 61 6D 0A 78 9C ED 9C CD 6B 1B C7 1B C7 87 39 E8 AE 9B 0E 31 39 D9 02 09 91 4B 0D F9 0F 84 17 4B C7 1E 4A AE A9 11 C4 92 31 B9 04 7A B4 31 AD C9 0B 2B E7 0F C8 25 C6 26 09 2D 96 2C A1 DF A9 39 E4 87 49 E3 46 2E 2B 92 A2 53 7B EB A1 E4 50 84 66 76 E7 AB 76 76 F5 B6 7A 8F 63 79 }
		$sig2   = { 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 33 36 33 0A 2F 48 65 69 67 68 74 20 31 34 30 0A 2F 43 6F 6C 6F 72 53 70 61 63 65 20 2F 44 65 76 69 63 65 47 72 61 79 0A 2F 42 69 74 73 50 65 72 43 6F 6D 70 6F 6E 65 6E 74 20 38 0A 2F 46 69 6C 74 65 72 20 2F 46 6C 61 74 65 44 65 63 6F 64 65 0A 2F 4C 65 6E 67 74 68 20 33 39 38 31 3E 3E 20 73 74 72 65 61 6D 0A 78 9C ED 9D 7D 7C 14 C5 19 C7 37 C9 5D 12 92 90 40 08 41 2A BE A0 88 28 84 20 60 5B 25 80 48 D5 6A D5 2A D6 6A 0A 42 A5 7E C4 56 C0 B6 58 4B 2D 88 20 2F 96 8A 54 C1 37 A8 EF 82 55 AB 58 45 AA 58 05 3E 80 A8 A0 C8 A7 80 F1 03 0A D6 50 90 08 88 90 E4 EE 76 F7 F9 D5 }
		$sig3   = { 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 33 36 30 0A 2F 48 65 69 67 68 74 20 38 38 0A 2F 43 6F 6C 6F 72 53 70 61 63 65 20 5B 2F 49 43 43 42 61 73 65 64 20 39 20 30 20 52 5D 0A 2F 53 4D 61 73 6B 20 38 20 30 20 52 0A 2F 42 69 74 73 50 65 72 43 6F 6D 70 6F 6E 65 6E 74 20 38 0A 2F 46 69 6C 74 65 72 20 2F 46 6C 61 74 65 44 65 63 6F 64 65 0A 2F 4C 65 6E 67 74 68 20 36 34 38 36 3E 3E 20 73 74 72 65 61 6D 0A 78 9C ED 5D D9 73 DA 48 B7 67 47 48 68 97 D0 82 D8 C1 C6 18 DB 38 8E B7 C9 66 27 13 67 96 4C 5E BE 4A CD CB E4 35 55 B7 E6 FB FF 9F 6F 5D 7E 95 BE 5D DD 92 10 18 5B 38 EE DF 43 2A 16 A8 39 EA }
	condition:
		$header at 0 and any of ($sig*)
}

rule w9_c001_structure {
	meta:
		author      = "kyle eaton"
		date        = "2026-06-24"
		description = "repeated object parameters observed in fake w9 documents"
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$obj_7  = { 37 20 30 20 6F 62 6A 0A 3C 3C 2F 54 79 70 65 20 2F 58 4F 62 6A 65 63 74 0A 2F 53 75 62 74 79 70 65 20 2F 49 6D 61 67 65 0A }
		$obj_8  = { 0A 37 20 30 20 6F 62 6A 0A 3C 3C 2F 54 79 70 65 20 2F 58 4F 62 6A 65 63 74 0A 2F 53 75 62 74 79 70 65 20 2F 49 6D 61 67 65 0A }
		$lw_1   = { 3C 3C 2F 43 41 20 31 0A 2F 63 61 20 31 0A 2F 4C 43 20 30 0A 2F 4C 4A 20 30 0A 2F 4C 57 20 31 2E 35 32 36 39 39 39 39 35 0A 2F 4D 4C 20 31 30 0A 2F 53 41 20 74 72 75 65 0A 2F 42 4D 20 2F 4E 6F 72 6D 61 6C 3E 3E }
		$lw_2   = { 3C 3C 2F 43 41 20 31 0A 2F 63 61 20 31 0A 2F 4C 43 20 30 0A 2F 4C 4A 20 30 0A 2F 4C 57 20 2E 37 36 33 30 30 30 30 31 0A 2F 4D 4C 20 31 30 0A 2F 53 41 20 74 72 75 65 0A 2F 42 4D 20 2F 4E 6F 72 6D 61 6C 3E 3E }
		$lw_3   = { 3C 3C 2F 43 41 20 31 0A 2F 63 61 20 31 0A 2F 4C 43 20 30 0A 2F 4C 4A 20 30 0A 2F 4C 57 20 31 2E 31 34 34 39 39 39 39 38 0A 2F 4D 4C 20 31 30 0A 2F 53 41 20 74 72 75 65 0A 2F 42 4D 20 2F 4E 6F 72 6D 61 6C 3E 3E }
	condition:
		$header at 0
		and all of ($obj_*)
		and all of ($lw_*)
}

rule pdf_quote_lure_01 {
	meta:
		author      = "kyle eaton"
		date        = "2026-06-29"
		description = "Matches the rect value associated with a 'quote' themed PDF lure. All of the samples so far have been the same other than a modified date/time in the metadata."
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$rect   = { 2F 52 65 63 74 20 5B 32 33 30 2E 33 34 35 32 38 20 34 }
	condition:
		$header at 0 and $rect
}

rule pdf_w9_signature_c003 {
	meta:
		author      = "kyle eaton"
		date        = "2026-06-29"
		description = "matching on signature re-use in this set of fake w9 activity"
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$sig_1  = { 02 80 0A 00 28 00 A0 0A D6 57 B6 9A 8D AC 17 B6 37 30 DD DA 5C A0 92 0B 88 1D 64 8A 54 27 19 56 52 46 43 02 AC BF 79 1D 4A 30 0C 08 50 0B 34 00 50 07 C3 BF B6 67 FC 14 5F F6 46 FD 83 3C 3B 69 AD 7E D1 7F 16 F4 3F 0C EB 5A A1 03 C3 3F 0D B4 }
	condition:
		$header at 0 and any of ($sig_*)
}

rule pdf_blurred_invoice_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-07-06"
		description = "matching a blurred invoice lure used in malicious PDFs"
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$image  = { 2F 49 6D 61 67 65 0A 2F 4C 65 6E 67 74 68 20 39 36 34 38 38 0A 2F 46 69 6C 74 65 72 20 2F 46 6C 61 74 65 44 65 63 6F 64 65 0A 2F 57 69 64 74 68 20 34 34 38 0A 2F 48 65 69 67 68 74 20 36 30 30 0A }
	condition:
		$header at 0 and $image
}

rule w9inv_2page_image {
	meta:
		author      = "kyle eaton"
		date        = "2026-07-07"
		description = "PDF with specific invoice and w9 images embedded"
		feed_tier = "core"
	strings:
		$header     = { 25 50 44 46 2D 31 2E }
		$w9_img_01  = { FD F6 C1 1C 52 10 B9 FF 00 3C 7A D2 95 C8 DB D6 8F 42 38 E3 AD 30 13 2A 46 D3 C6 7D E9 72 32 39 E7 B5 04 00 3E 5E 45 20 C0 19 EF D7 F3 A0 62 F1 9C 9E C6 8C 91 D7 8C 51 9C F5 ED 47 CD D0 8C D0 21 71 C7 A8 34 DF 62 7F CF E3 4E ED EB 49 }
		$inv_img_01 = { FF DD 00 04 00 50 FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 FD F7 20 67 BD 27 71 91 CD 03 23 9F 5A 07 2D 4C 03 AF 3E 87 A5 27 D3 A1 ED 48 33 82 07 18 EF CF 5A 5E B9 E7 8F 4A 40 80 76 C9 E0 E3 07 D6 8C 1E B9 E9 F9 7E 14 10 46 00 E8 29 C7 38 39 1C 0A 06 34 EE C1 2B C5 0C 40 19 3C 7B 50 47 }
	condition:
		$header and (any of ($w9_img*) or any of ($inv_img*))
}

rule pdf_js_function_box_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-07-07"
		description = "matching javascript for PDFs with box shaped lure and embedded javascript - s/o greg"
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$js1    = { 2E 72 65 70 6C 61 63 65 28 2F 5C 5C 78 2F 67 2C 20 22 25 22 29 }
		$js2    = { 2F 4A 61 76 61 53 63 72 69 70 74 0A 2F 4A 53 20 28 76 61 72 20 }
	condition:
		$header at 0 and $js1 and $js2
}

rule pdf_rect_size_box_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-07-07"
		description = "matching rect sizes for PDFs with box shaped lure and embedded javascript - s/o greg"
		feed_tier = "core"
	strings:
		$header    = { 25 50 44 46 2D 31 2E }
		$rect_size = { 2f 52 65 63 74 20 5b 32 38 30 20 33 34 30 20 34 32 30 20 33 37 32 5d }
	condition:
		$header at 0 and $rect_size
}

rule pdf_view_doc_here_title_box {
	meta:
		aurthor     = "kyle eaton"
		date        = "2026-07-09"
		description = "matching PDFs with VIEW DOCUMENT HERE language, matching specific title and positioning parameters"
		feed_tier = "core"
	strings:
		$header     = { 25 50 44 46 2D 31 2E }
		$title      = { 2F 54 69 74 6C 65 20 28 56 49 45 57 20 44 4F 43 55 4D 45 4E 54 53 20 48 45 52 45 29 0A 2F 44 65 73 74 20 5B 35 20 30 20 52 20 2F 58 59 5A 20 36 39 }
		$link       = { 2F 52 65 63 74 20 5B 30 20 37 39 32 20 30 20 37 39 32 5D }
		$image_size = { 20 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 32 37 32 0A 2F 48 65 69 67 68 74 20 33 33 33 0A }
	condition:
		$header at 0 and $image_size and ($title or $link)
}

rule pdf_prompt_ack_secure_document_link {
	meta:
		author      = "kyle eaton"
		date        = "2026-07-14"
		description = "PDF with a 'please acknowledge quickly' lure and an open secure document button, matching the button positioning"
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$rect   = { 2F 52 65 63 74 20 5B 20 35 33 2E 32 35 20 34 32 35 }
	condition:
		$header at 0 and $rect
}

rule pdf_prompt_ack_secure_document_image_sizes {
	meta:
		author      = "kyle eaton"
		date        = "2026-07-14"
		description = "PDF with a 'please acknowledge quickly' lure and an open secure document button, matching the clip art sizes"
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D 31 2E }
		$img1   = { 2F 53 75 62 74 79 70 65 20 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 31 36 34 0A 2F 48 65 69 67 68 74 20 31 36 34 0A 2F 42 69 74 73 50 65 72 43 6F 6D 70 6F 6E 65 6E 74 20 38 0A 2F 43 6F 6C 6F 72 53 70 61 63 65 20 2F 44 65 76 69 63 65 47 72 61 79 0A }
		$img2   = { 2F 53 75 62 74 79 70 65 20 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 31 36 34 0A 2F 48 65 69 67 68 74 20 31 36 34 0A 2F 42 69 74 73 50 65 72 43 6F 6D 70 6F 6E 65 6E 74 20 38 0A 2F 43 6F 6C 6F 72 53 70 61 63 65 20 2F 44 65 76 69 63 65 52 47 42 }
	condition:
		$header at 0 and all of ($img*)
}

rule quickbooks_pdf_payment_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-08-12"
		description = "matching a quickbook lure observed in malicious PDFs (error in payment processing)"
		feed_tier = "core"
	strings:
		$header         = { 25 50 44 46 2D }
		$qb_logo        = { 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 33 31 30 0A 2F 48 65 69 67 68 74 20 31 33 36 0A 2F }
		$optional_image = { 2F 53 75 62 74 79 70 65 20 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 31 32 30 30 0A 2F 48 65 69 67 68 74 20 31 30 30 }
	condition:
		$header at 0
		and $qb_logo
		and 1 of ($optional_*)
}

rule pdf_rfp_template_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-08-11"
		description = "Matches PDF with a templated RPF lure."
		feed_tier = "core"
	strings:
		$header  = { 25 50 44 46 2D }
		$title   = { 31 20 30 20 6F 62 6A 0A 3C 3C 2F 54 69 74 6C 65 20 28 52 65 71 75 65 73 74 20 66 6F 72 20 50 72 6F 70 6F 73 61 6C 20 }
		$a_rect1 = "/Rect [90.75"
		$a_rect2 = /\/Rect \[208\.5\s[\d.]+\s403\.5/
		$b_rect  = /\/Rect \[218\.25\s[\d.]+\s393\.75/
		$c_rect1 = /\/Rect \[213\.75\s[\d.]+\s398\.25/
		$c_img   = { 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 32 36 33 38 0A 2F 48 65 69 67 68 74 20 33 34 34 38 }
		$d_rect  = { 2F 52 65 63 74 20 5B 31 30 38 20 }
	condition:
		$header at 0
		and $title
		and (
			all of ($a_*)
			or all of ($c_*)
			or $b_rect
			or $d_rect
		)
}

rule pdf_templated_lure_blue_white {
	meta:
		author      = "kyle eaton"
		date        = "2026-08-11"
		description = "Matching a specific templated PDF lure (mainly blue and white) with a specfic rect value and page size"
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D }
		$rect_1 = { 5B 31 32 37 2E 35 20 31 32 38 2E 36 36 39 39 38 33 20 33 31 38 2E 37 35 20 31 36 33 2E 31 36 39 39 38 33 5D }
		$mb     = { 2F 4D 65 64 69 61 42 6F 78 20 5B 30 20 30 20 34 34 35 2E 39 32 20 36 33 31 2E 39 32 5D }
	condition:
		$header at 0
		and $rect_1
		and $mb   
}

rule pdf_blue_confidential_fax_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-08-12"
		description = "matching PDFs with a blue 'confidential fax' lure, based on specific overlaps"
		feed_tier = "core"
	strings:
		$header = { 25 50 44 46 2D }
		$rect   = { 2F 52 65 63 74 20 5B 32 37 39 20 33 39 39 2E 37 35 20 35 31 33 20 34 34 30 2E 32 35 5D }
	condition:
		$header at 0
		and $rect
}

rule pdf_doubloon_dredger_template_1 {
    meta:
        author      = "kyle eaton"
        date        = "2026-08-21"
        description = "PDF matching known DOUBLOON DREDGER template"
        feed_tier = "core"
    strings:
        $header   = { 25 50 44 46 2D }
        $obj_2    = { 32 20 30 20 6F 62 6A 0A 3C 3C 0A 2F 54 79 70 65 20 2F 43 61 74 61 6C 6F 67 0A 2F 50 61 67 65 73 20 34 20 30 20 52 0A 2F 56 69 65 77 65 72 50 72 65 66 65 72 65 6E 63 65 73 20 35 20 30 20 52 0A 2F 41 63 72 6F 46 6F 72 6D 20 36 20 30 20 52 0A 2F 56 65 72 73 69 6F 6E 20 2F 31 23 32 45 35 0A 3E 3E 0A 65 6E 64 6F 62 6A }
        $stream_1 = { 3C 3C 0A 2F 46 69 6C 74 65 72 20 2F 46 6C 61 74 65 44 65 63 6F 64 65 0A 2F 4C 65 6E 67 74 68 20 33 30 35 0A 3E 3E }
        $stream_2 = { 6F 62 6A 0A 3C 3C 0A 2F 46 69 6C 74 65 72 20 2F 46 6C 61 74 65 44 65 63 6F 64 65 0A 2F 4C 65 6E 67 74 68 20 33 32 34 0A 3E 3E 0A 73 74 72 65 61 6D }
    condition:
        $header at 0
        and $obj_2
        and $stream_1
        and $stream_2
}

rule pdf_rfp_bw_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-09-01"
		updated     = "2026-09-22"
		description = "matching a black and white RPF lure. Specifically some of the generation artifacts in the images."
		feed_tier = "core"
	strings:
		$jpg_01           = { ff c0 00 0b 08 0d 78 0a 4e 01 01 11 00 ff c4 00 19 00 01 00 03 01 01 00 00 00 00 00 00 00 00 00 00 00 00 02 03 04 01 07 ff c4 00 19 10 01 00 03 01 01 00 00 00 00 00 00 00 00 00 00 00 00 01 02 12 11 03 ff da 00 08 01 01 00 00 3f 00 f3 f0 [23000] 25 0e ba 3a 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 03 83 8e 4a 32 84 a1 2a ec aa ca 6e a2 ea }
		$img_obj          = { 3C 3C 2F 54 79 70 65 20 2F 58 4F 62 6A 65 63 74 0A 2F 53 75 62 74 79 70 65 20 2F 49 6D 61 67 65 0A 2F 57 69 64 74 68 20 32 36 33 38 0A 2F 48 65 69 67 68 74 20 33 34 34 38 0A 2F 43 6F 6C 6F 72 53 70 61 63 65 20 2F 44 65 76 69 63 65 47 72 61 79 0A 2F 42 69 74 73 50 65 72 43 6F 6D 70 6F 6E 65 6E 74 20 38 0A 2F 46 69 6C 74 65 72 20 2F 44 43 54 44 65 63 6F 64 65 0A 2F 43 6F 6C 6F 72 54 72 61 6E 73 66 6F 72 6D 20 30 0A 2F 4C 65 6E 67 74 68 20 36 39 35 30 32 3E 3E }
		$bbox_a           = { 2F 42 42 6F 78 20 5B 2D 34 34 20 2D 31 37 32 20 32 35 39 34 20 31 30 35 34 5D }
		$stream_content_a = { 78 9C 2B E4 32 32 33 B6 50 30 00 42 5D 43 23 23 33 05 5D 13 13 05 43 03 53 13 85 E4 5C 2E 03 B0 78 90 BB 02 84 51 94 CE A5 EF 6E AC 90 5E CC A5 1F 61 68 AA E0 92 CF 15 C8 05 00 96 1D 0C EE }
	condition:
		uint32be(0) == 0x25504446
		and (
			(@img_obj < @jpg_01)
			or ($bbox_a and $stream_content_a)
		)
}

rule pdf_w9_signatures {
	meta:
		author      = "kyle eaton"
		date        = "2026-09-16"
		description = "matching PDFs with signatures observed in fake w9 documents"
		feed_tier = "core"
	strings:
		$noel_docusign = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 FE FC 39 E7 DF AF 3D 78 C7 3E BC 60 73 DB 8A 00 51 96 3D F2 3A 73 D3 D7 1E 9F E7 DE 80 FE BF AF EB F2 17 63 72 31 C1 EA 33 D7 EB C7 3D 07 5D DD 3F 0A 00 5D AF D7 9C FA E7 D7 A8 FC 70 3B F6 EF 40 09 B1 B0 47 63 C9 19 18 3E E7 B5 00 27 3B C2 E4 EF }
		$signature_from_linkedin_related_w9 = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 F9 52 80 0A 00 28 00 A0 02 80 0A 00 28 00 A0 02 80 0A 00 28 00 A0 02 80 0A 00 28 03 4E 2D 0B 52 96 DE }
		$signature_blue_jb = { FF DA 00 0C 03 00 00 01 11 02 11 00 3F 00 95 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 02 22 20 22 22 0F FF D0 95 22 22 02 22 20 22 22 02 2E 6A 2A 19 F1 29 9B 05 3C 6E 92 47 5F 4B 5A 2E E3 60 49 DB BC 16 5B D2 8D }
	condition:
		uint32be(0) == 0x25504446
		and any of them
}

rule pdf_msft_lure_signature {
	meta:
		author      = "kyle eaton"
		date        = "2026-09-16"
		update		= "2026-09-28"
		description = "matching a signature observed in a microsoft themed cred phish pdf"
		feed_tier = "core"
	strings:
		$msft_logo = { 80 88 88 08 88 80 88 88 08 88 80 88 88 08 88 80 88 88 08 88 80 88 88 08 88 80 88 88 08 88 83 F2 0A 2A 8B 32 31 4D EA D3 89 DF 4B 6E AE 74 30 88 9A E0 D0 C6 91 A9 ED 0A 2E 31 DE 25 FB 52 4F 41 9F }
		$signature = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 F9 FE 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 2B 5F 4E F0 ED DD F2 2C D2 62 DA }
	condition:
		uint32be(0) == 0x25504446
		and any of them
}

rule pdf_blurred_cred_phish_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-09-16"
		description = "matching a blurred lure in a cred phish pdf"
		feed_tier = "core"
	strings:
		$blurred_1_size     = { 2F 48 65 69 67 68 74 20 38 32 31 0D 0A 2F 57 69 64 74 68 20 36 36 35 0D 0A }
		$blurred_1_stream_a = { FC BF FE 6B 6A 6A 6A 6A 6A 6A 6A 6A 6A 6A 6A 6A 6A 6A 6A }
		$blurred_1_stream_b = { 6A 6A 6A 6A EA 5C F4 B7 A9 57 55 A7 9E 7A 53 53 }
		$button_1_size      = { 2F 48 65 69 67 68 74 20 34 38 0D 0A 2F 57 69 64 74 68 20 32 31 32 0D 0A }
		$button_1_stream    = { E2 E0 0C E3 07 71 43 60 20 48 80 00 01 C2 A2 F3 }
		$id                 = "<E854E2C5C4EBF4F5474ABB546A53B342>"
	condition:
		uint32be(0) == 0x25504446
		and any of them
}

rule pdf_teal_web2pdf {
	meta:
		author      = "kyle eaton"
		date        = "2026-09-22"
		description = "matching PDFs with a teal sharepoint lure"
		feed_tier = "core"
	strings:
		$rect = { 2F 52 65 63 74 20 5B 32 34 38 2E 32 35 20 35 38 33 2E 35 20 33 36 33 2E 37 35 20 36 30 38 2E 32 35 5D }
	condition:
		uint32be(0) == 0x25504446
		and $rect
}

rule pdf_quickbooks_toad_lure_blank_page {
	meta:
		author      = "kyle eaton"
		date        = "2026-09-29"
		description = "matching the blank page object used in specific quickbooks TOAD lure"
		feed_tier = "core"
	strings:
		$empty_page = { 3C 3C 0A 2F 54 79 70 65 20 2F 50 61 67 65 0A 2F 52 65 73 6F 75 72 63 65 73 20 3C 3C 0A 3E 3E 0A 2F 4D 65 64 69 61 42 6F 78 20 5B 20 30 20 30 20 35 39 35 20 38 34 32 20 5D }
	condition:
		uint32be(0) == 0x25504446
		and $empty_page
}

rule pdf_blue_fax_phish_lure {
	meta:
		author = "kyle eaton"
		date   = "2026-09-29"
		description = "matching rectangle values in a blue fax lure PDF document"
		feed_tier = "core"
	strings:
		$rect = { 2F 52 65 63 74 20 5B 32 37 39 20 33 39 39 2E 37 35 }
	condition:
		uint32be(0) == 0x25504446
		and $rect
}

rule pdf_generic_msft_compensation_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-09-30"
		description = "matching rectangle values in generic msft compensation lure"
		feed_tier = "core"
	strings:
		$rect1 = "/Rect [45.7500000  573.500000"
		$rect2 = "/Rect [134.250000  609.500000"
		$rect3 = "/Rect [45.7500000  510.500000"
	condition:
		uint32be(0) == 0x25504446
		and all of them
}

rule pdf_msft_teams_planner_purple_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-01"
		description = "PDF with generic purple microsoft teams planner template"
		feed_tier = "core"
	strings:
		$rect = { 2F 52 65 63 74 20 5B 32 33 37 20 20 35 35 39 2E 32 35 30 30 30 30 }
	condition:
		uint32be(0) == 0x25504446
		and $rect
}

rule pdf_w9_signature_bytes {
	meta:
		author = "kyle eaton"
		date   = "2026-10-02"
		description = "PDF matching stream bytes for a signature used in fake W9"
		feed_tier = "core"
	strings:
		$stream = {78 9C ED 9D 09 5C 15 D5 F7 C0 9F 68 86 5B 96 9A}
	condition:
		uint32be(0) == 0x25504446
		and $stream
}

rule pdf_fake_linkedIn_invoice_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-02"
		description = "matching lure bytes observed in fake linkedin invoice"
		feed_tier = "core"
	strings:
		$linkedin_lure = { FF DD 00 04 00 1B FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 FA A6 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 02 8A 28 A0 08 89 0A B9 3C 01 5F 39 78 AF C7 DA 96 A7 78 F6 DA 54 AD 6F 6D 19 2A 0A 1D AC F8 3F 7B 23 90 0F 61 F9 FB 7B F6 B0 CC 9A 55 D3 A9 C1 10 B9 07 FE 02 6B E3 7C 1C 66 BD 9C A3 0F 09 B9 4E 6A F6 }
	condition:
		uint32be(0) == 0x25504446
		and $linkedin_lure
}

rule pdf_ssa_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-05"
		description = "PDF matching stream bytes for a lure used in social security cred phish"
		feed_tier = "core"
	strings:
		$stream = { FF 93 DF 58 A8 0D 39 26 E0 39 81 03 EF 7A C1 69 }
	condition:
		uint32be(0) == 0x25504446
		and $stream
}

rule pdf_fake_invoice_template {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-05"
		description = "pdf matching a fake invoice template"
		feed_tier = "core"
	strings:
		$content = { 2F 42 42 6F 78 20 5B 33 38 37 20 31 31 35 20 32 31 36 33 20 31 38 34 34 5D }
	condition:
		uint32be(0) == 0x25504446
		and $content
}

rule pdf_ITA_signature_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-06"
		description = "pdf matching a fake US Dept of Commerce International Trade Administration lure"
		feed_tier = "core"
	strings:
		$stream1 = { A2 32 AB FB F5 02 }
		$stream2 = { 12 63 C5 D8 42 6C }
	condition:
		uint32be(0) == 0x25504446
		and $stream1 and $stream2
}

rule pdf_red_adobe_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-07"
		description = "pdf rect value from red adobe lure"
		feed_tier = "core"
	strings:
		$rect = { 2F 52 65 63 74 20 5B 31 38 36 20 31 38 38 2E 32 35 20 [5-6] 20 32 32 32 2E 37 35 5D }
	condition:
		uint32be(0) == 0x25504446
		and $rect
}

rule pdf_blue_oneDrive_lure_structure {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-08"
		description = "PDF with specific OneDrive lure, matching on templated structure in the document."
		feed_tier = "core"
	strings:
		$ref_obj_3  = { 0A 2F 49 6E 66 6F 20 33 20 30 20 52 0A }
		$num_obj_3  = /[^0-9]3 0 obj/
		$ref_obj_4  = { 2F 50 61 67 65 73 20 34 20 30 20 52 }
		$num_obj_4  = /[^0-9]4 0 obj/
		$ref_obj_5  = { 2F 41 46 20 5B 35 20 30 20 52 5D }
		$num_obj_5  = /[^0-9]5 0 obj/
		$ref_obj_6  = { 2F 4E 61 6D 65 73 20 36 20 30 20 52 }
		$num_obj_6  = /[^0-9]6 0 obj/
		$ref_obj_23 = { 2F 46 20 32 33 20 30 20 52 }
		$num_obj_23 = /[^0-9]23 0 obj/
	condition:
		uint32be(0) == 0x25504446
		and all of ($ref_*)
		and none of ($num_*)
}

rule pdf_blue_oneDrive_lure_2 {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-14"
		description = "PDF matching specific blue oneDrive lure"
		feed_tier = "core"
	strings:
		$jpg_onedrive_1 = { 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 2A D5 96 9F 3D E9 F9 00 54 1D 5C F4 AD 54 F0 FD B8 5F 9E }
		$cid_font       = "/CIDFontType2"
		$arialReg       = "ArialRegular"
		$arialBold      = "ArialBold"
	condition:
		uint32be(0) == 0x25504446
		and any of ($jpg*)
		and (
			#cid_font == 2
			and $arialReg and $arialBold
		)
}

rule pdf_small_qr_phishing_template {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-19"
		description = "looking for pdfs matching a specific page size with very few objects per the xref table and string counts."
		feed_tier = "core"
	strings:
		$mb   = { 2F 4D 65 64 69 61 42 6F 78 20 5B 20 30 20 30 20 35 39 35 2E 32 37 35 35 39 30 34 39 20 38 34 31 2E 38 38 }
		$xref = { 65 6E 64 6F 62 6A 0A 0A 78 72 65 66 0A 30 20 37 0A }
		$obj  = " 0 obj"
	condition:
		uint32be(0) == 0x25504446
		and $mb and $xref and #obj == 6
}

rule pdf_gcpay_blurred_check {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-19"
		description = "matching PDFs with a blurred 'check' image, observed in GCPay cred phishing lures"
		feed_tier = "core"
	strings:
		$jpeg = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 FA F1 68 94 4C A2 A6 CB 52 CB 05 EC B5 2D 36 0B 59 6A 96 0B 59 6A D8 0B 59 6A D9 60 B5 96 A9 60 B5 96 AD 80 B5 96 AD 96 0B 59 6A 96 0B 59 6A D8 0B 59 6A D9 60 B5 96 A9 60 B5 96 AD 80 B5 96 AD 96 0B 59 6A 96 0B 59 6A D8 0B 59 6A D9 60 B5 96 A9 60 B5 96 AD 80 B5 96 AD 96 0B 59 6A 96 0B 59 6A D8 }
	condition:
		uint32be(0) == 0x25504446
		and $jpeg
}

rule pdf_suspect_guardbreak_strings {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-19"
		description = "pdf containing dict keys related to guardbreak techniques"
		feed_tier = "core"
	strings:
		$key_a = ">>/instractions("
		$key_b = ">>/instructions("
		$key_c = ">>/instraction("
		$key_d = ">>/instruction("
	condition:
		uint32be(0) == 0x25504446
		and any of ($key_*)
}

rule pdf_w9_signature_c004 {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-23"
		description = "fake w9 lure with specific signature/size"
		feed_tier = "core"
	strings:
		$stream = { BC A2 AE 67 E2 81 EB 1A 77 F1 20 61 15 D7 64 E3 81 C6 0B 0F A2 6E 76 3D E2 15 AF E0 B5 AB 62 A2 }
		$size   = { 2F 49 6D 61 67 65 0A 2F 48 65 69 67 68 74 20 31 30 39 0A 2F 57 69 64 74 68 20 31 32 37 0A 2F }
	condition:
		uint32be(0) == 0x25504446
		and ($stream or $size)
}

rule pdf_quickbooks_payment_image_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-10-23"
		description = "quickbooks PDF lure used in TOAD campaigns"
		feed_tier = "core"
	strings:
		$jpg_01 = { A2 8A 28 00 A2 8A 28 00 A2 8A 28 00 A2 8A E2 7F 68 4F 18 D8 F8 2F E1 17 88 EF B5 1D 6B 51 F0 F5 8D }
	condition:
		uint32be(0) == 0x25504446
		and $jpg_01
}

rule pdf_payment_confirmation_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-11-02"
		description = "PDF matching stream content from payment confirmation lures"
		feed_tier = "core"
	strings:
		$stream = { 78 9C 9D 57 79 6C 23 57 19 7F 6F 66 EC F8 8E AF F1 99 D8 E3 23 3E 12 1F 9B 38 B6 93 AC 93 DD 4D 36 BB D9 64 B3 E9 26 D9 6D B7 DD 76 EB D8 93 C4 AD 2F 6C 67 B3 EE 6E 81 0A 4A 0B 94 A3 7F 50 55 45 15 A0 02 A2 52 0B 42 08 04 94 53 82 22 04 42 AA F8 A3 88 3F 28 5B 51 C4 A9 AA A8 48 88 B2 0E DF BC }
	condition:
		uint32be(0) == 0x25504446
		and $stream
}

rule pdf_disclosure_slop_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-11-05"
		description = "disclosure/signature request slop lure"
		feed_tier = "core"
	strings:
		$mb   = { 5B 30 2E 30 30 30 20 30 2E 30 30 30 20 38 34 31 2E 38 39 30 20 31 31 39 30 2E 35 35 30 5D 0A }
		$rect = { 2F 52 65 63 74 20 5B 20 33 34 32 2E 37 39 33 31 20 }
	condition:
		uint32be(0) == 0x25504446
		and $mb and $rect
}

rule pdf_enc_adobe_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-11-09"
		description = "Adobe 'view secure document' lure - typically seen delivered encrypted with password in message body. Rule is looking for objects of specific sizes that they've used repeatedly."
		feed_tier = "core"
	strings:
		$obj1       = "<</Alternate/DeviceRGB/Filter/FlateDecode/Length 2640/N 3>>"
		$img_params = "/DeviceGray/Filter/FlateDecode/Height 833/Interpolate true/Length 4608/"
	condition:
		uint32be(0) == 0x25504446
		and $obj1 and $img_params

}

rule pdf_blue_remittance_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-11-10"
		description = "PDF containing one of two images observed in a fake remittance lure"
		feed_tier = "core"
	strings:
		$jpg1 = { 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 04 1C E6 B5 2E E5 B0 16 B3 35 69 69 64 BB DC 89 EF 50 28 33 12 48 C4 76 8B 22 35 54 0B D8 13 70 A3 FD 45 F9 81 54 00 00 00 00 00 00 00 00 00 00 }
		$jpg2 = { 00 00 00 00 00 00 00 00 00 00 1E 62 44 6C 26 2B DD BC 80 63 6A 16 AA 9B 20 B8 46 8C D4 EB 50 2C }
	condition:
		uint32be(0) == 0x25504446
		and any of ($jpg*)
}

rule pdf_click_to_view_red_lure {
	meta:
		author      = "kyle eaton"
		date        = "2026-11-16"
		description = "PDF document with a generic 'click to view pdf' lure"
		feed_tier = "core"
	strings:
		$image = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 F7 EA 28 A2 80 0A 29 29 68 01 29 68 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 28 A2 80 12 8A 5A 28 00 A4 A5 A2 80 0A 28 A2 80 }
	condition:
		uint32be(0) == 0x25504446
		and $image
}

rule pdf_blue_view_doc {
	meta:
		author      = "kyle eaton"
		date        = "2026-12-08"
		description = "PDF matching link location for blue 'view document' lure."
		feed_tier = "core"
	strings:
		$rect  = { 2F 52 65 63 74 20 5B 31 39 33 2E 35 20 35 34 31 2E 33 38 }
		$title = "/Title (Document Notification)"
	condition:
		uint32be(0) == 0x25504446
		and $rect
		and $title
}

rule PDF_scamlan_loans {
	meta:
		author      = "kyle eaton"
		date        = "2026-12-29"
		description = "PDF matching loan solicitation documents"
		feed_tier = "core"
	strings:
		$img1 = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 F7 58 FA 52 D2 46 38 A7 E2 80 19 9C 52 83 48 45 33 38 }
		$img2 = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 F7 FA 28 A2 80 13 BD 18 A3 BD 63 6A 9A FD 8E 93 75 65 6B }
		$img3 = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 F7 FA 28 A2 80 0A 28 A2 80 0A 28 A2 80 0A 2A 09 25 8E }
		$img4 = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 E5 F4 9D 0F 46 F0 EF 82 34 1F 10 4F A4 5A EA 3A 8D E3 }
		$img5 = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 C2 D2 85 BF 85 BE 1D F8 73 59 D2 A0 B2 3A 9D CB 4B 24 }
		$img6 = { FF DA 00 0C 03 01 00 02 11 03 11 00 3F 00 F7 FA 28 A2 80 0A 28 A2 80 0A 28 A6 86 04 64 10 47 AD }
	condition:
		uint32be(0) == 0x25504446
		and any of ($img*)
}

