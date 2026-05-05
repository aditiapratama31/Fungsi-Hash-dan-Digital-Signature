<?php
/**
 * SISTEM VERIFIKATOR DOKUMEN (RSA DIGITAL SIGNATURE)
 * Dibuat sesuai modul praktikum kriptografi.
 */

// Konfigurasi OpenSSL - Menyesuaikan path Laragon
$opensslConfig = 'C:/laragon/bin/php/php-8.1.10-Win32-vs16-x64/extras/ssl/openssl.cnf';

// Fungsi: Generate RSA Keys
function generate_rsa_keys($configPath) {
    $config = [
        "digest_alg" => "sha256",
        "private_key_bits" => 2048,
        "private_key_type" => OPENSSL_KEYTYPE_RSA,
        "config" => $configPath,
    ];

    $res = openssl_pkey_new($config);

    if (!$res) {
        $err = "";
        while ($msg = openssl_error_string()) $err .= $msg . " ";
        return ['error' => 'Gagal generate: ' . $err];
    }
    
    openssl_pkey_export($res, $private_key, null, $config);
    $key_details = openssl_pkey_get_details($res);
    $public_key = $key_details["key"];

    return ['public' => $public_key, 'private' => $private_key];
}

// Fungsi: Tanda Tangani (Sign)
function sign_document($data, $private_key) {
    if (empty($data) || empty($private_key)) return ['error' => 'Dokumen dan Private Key wajib diisi!'];
    
    $signature = '';
    $success = openssl_sign($data, $signature, $private_key, OPENSSL_ALGO_SHA256);
    
    if ($success) {
        return ['success' => base64_encode($signature)];
    }
    return ['error' => 'Gagal menandatangani. Pastikan Private Key benar.'];
}

// Fungsi: Verify
function verify_document($dokumen, $signature_b64, $public_key_string) {
    if (empty($dokumen) || empty($signature_b64) || empty($public_key_string)) {
        return ['error' => 'Semua field wajib diisi untuk verifikasi!'];
    }

    $public_key = openssl_pkey_get_public($public_key_string);
    if (!$public_key) return ['error' => 'Public Key tidak valid.'];
    
    $signature_biner = base64_decode($signature_b64, true);
    if (!$signature_biner) return ['error' => 'Format Signature bukan Base64.'];

    $status = openssl_verify($dokumen, $signature_biner, $public_key, OPENSSL_ALGO_SHA256);
    
    if ($status === 1) {
        return ['success' => '✅ SAH! Dokumen ASLI dan tidak dimodifikasi.'];
    } elseif ($status === 0) {
        return ['warning' => '❌ PALSU! Dokumen telah dimodifikasi (Tampered).'];
    } else {
        return ['error' => 'Terjadi kesalahan saat verifikasi: ' . openssl_error_string()];
    }
}

$hasil = null;
$type = ""; // success, error, warning

if ($_SERVER["REQUEST_METHOD"] == "POST") {
    $aksi = $_POST['aksi'] ?? '';
    $dok = $_POST['dokumen'] ?? '';
    $sign = $_POST['signature'] ?? '';
    $kunci = $_POST['kunci'] ?? '';

    switch ($aksi) {
        case 'generate':
            $res = generate_rsa_keys($opensslConfig);
            if (isset($res['error'])) {
                $hasil = $res['error'];
                $type = "error";
            } else {
                $hasil = "PRIVATE KEY:\n" . $res['private'] . "\n\nPUBLIC KEY:\n" . $res['public'];
                $type = "success";
            }
            break;
        case 'sign':
            $res = sign_document($dok, $kunci);
            if (isset($res['error'])) {
                $hasil = $res['error'];
                $type = "error";
            } else {
                $hasil = $res['success'];
                $type = "success";
            }
            break;
        case 'verify':
            $res = verify_document($dok, $sign, $kunci);
            if (isset($res['error'])) {
                $hasil = $res['error'];
                $type = "error";
            } elseif (isset($res['warning'])) {
                $hasil = $res['warning'];
                $type = "warning";
            } else {
                $hasil = $res['success'];
                $type = "success";
            }
            break;
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Verifikator Dokumen | Cryptography System</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600&family=JetBrains+Mono&display=swap" rel="stylesheet">
    <style>
        :root {
            --primary: #6366f1;
            --primary-hover: #4f46e5;
            --bg: #0f172a;
            --card-bg: rgba(30, 41, 59, 0.7);
            --text: #f8fafc;
            --text-muted: #94a3b8;
            --border: rgba(255, 255, 255, 0.1);
            --success: #10b981;
            --error: #ef4444;
            --warning: #f59e0b;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            font-family: 'Outfit', sans-serif;
            background: var(--bg);
            background-image: 
                radial-gradient(circle at 0% 0%, rgba(99, 102, 241, 0.15) 0%, transparent 50%),
                radial-gradient(circle at 100% 100%, rgba(16, 185, 129, 0.1) 0%, transparent 50%);
            color: var(--text);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 2rem;
        }

        .container {
            width: 100%;
            max-width: 800px;
            background: var(--card-bg);
            backdrop-filter: blur(12px);
            border: 1px solid var(--border);
            border-radius: 24px;
            padding: 2.5rem;
            box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.5);
        }

        header { text-align: center; margin-bottom: 2rem; }
        h1 { font-size: 2rem; font-weight: 600; margin-bottom: 0.5rem; background: linear-gradient(to right, #818cf8, #34d399); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
        p.subtitle { color: var(--text-muted); font-size: 0.95rem; }

        .form-group { margin-bottom: 1.5rem; }
        label { display: block; margin-bottom: 0.5rem; font-weight: 400; color: var(--text-muted); font-size: 0.9rem; }

        select, textarea {
            width: 100%;
            background: rgba(15, 23, 42, 0.6);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 1rem;
            color: var(--text);
            font-family: inherit;
            font-size: 1rem;
            transition: all 0.3s ease;
        }

        textarea { font-family: 'JetBrains Mono', monospace; font-size: 0.85rem; min-height: 120px; resize: vertical; }
        select:focus, textarea:focus { outline: none; border-color: var(--primary); box-shadow: 0 0 0 4px rgba(99, 102, 241, 0.2); }

        button {
            width: 100%;
            background: var(--primary);
            color: white;
            border: none;
            border-radius: 12px;
            padding: 1rem;
            font-size: 1rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s ease;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 0.5rem;
        }

        button:hover { background: var(--primary-hover); transform: translateY(-2px); box-shadow: 0 10px 15px -3px rgba(99, 102, 241, 0.4); }
        button:active { transform: translateY(0); }

        .result-box {
            margin-top: 2rem;
            padding: 1.5rem;
            border-radius: 16px;
            border: 1px solid var(--border);
            animation: slideUp 0.4s ease-out;
        }

        .result-box.success { background: rgba(16, 185, 129, 0.1); border-color: rgba(16, 185, 129, 0.3); }
        .result-box.error { background: rgba(239, 68, 68, 0.1); border-color: rgba(239, 68, 68, 0.3); }
        .result-box.warning { background: rgba(245, 158, 11, 0.1); border-color: rgba(245, 158, 11, 0.3); }

        .result-header { font-weight: 600; margin-bottom: 0.75rem; display: flex; align-items: center; gap: 0.5rem; }
        .result-content { font-family: 'JetBrains Mono', monospace; font-size: 0.85rem; white-space: pre-wrap; word-break: break-all; opacity: 0.9; }

        @keyframes slideUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }

        .options-grid { display: grid; grid-template-columns: 1fr; gap: 1rem; margin-bottom: 1.5rem; }
        @media (min-width: 640px) { .options-grid { grid-template-columns: 1fr; } }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>Verifikator Dokumen</h1>
            <p class="subtitle">Sistem Tanda Tangan Digital RSA & Deteksi Modifikasi</p>
        </header>

        <form method="POST" id="cryptoForm">
            <div class="form-group">
                <label for="aksi">Langkah Praktikum</label>
                <select name="aksi" id="aksi" onchange="updateFields()">
                    <option value="generate" <?php echo ($aksi == 'generate') ? 'selected' : ''; ?>>1. Generate Keypair (Kunci Publik & Privat)</option>
                    <option value="sign" <?php echo ($aksi == 'sign') ? 'selected' : ''; ?>>2. Sign Dokumen (Tanda Tangani)</option>
                    <option value="verify" <?php echo ($aksi == 'verify') ? 'selected' : ''; ?>>3. Verifikasi Keaslian (Deteksi Modifikasi)</option>
                </select>
            </div>

            <div class="form-group" id="dokumenGroup">
                <label for="dokumen">Isi Dokumen / Pesan</label>
                <textarea name="dokumen" id="dokumen" placeholder="Contoh: Transfer ke Budi: Rp 100.000"><?php echo htmlspecialchars($dok); ?></textarea>
            </div>

            <div class="form-group" id="signatureGroup" style="display: none;">
                <label for="signature">Signature (Base64)</label>
                <textarea name="signature" id="signature" placeholder="Paste signature di sini..."><?php echo htmlspecialchars($sign); ?></textarea>
            </div>

            <div class="form-group" id="kunciGroup">
                <label for="kunci" id="labelKunci">Kunci (Private/Public)</label>
                <textarea name="kunci" id="kunci" placeholder="-----BEGIN RSA PRIVATE KEY-----..."><?php echo htmlspecialchars($kunci); ?></textarea>
            </div>

            <button type="submit">
                <svg width="20" height="20" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"></path></svg>
                Proses Sekarang
            </button>
        </form>

        <?php if ($hasil): ?>
        <div class="result-box <?php echo $type; ?>">
            <div class="result-header">
                <?php 
                if ($type == "success") echo "✅ Hasil Berhasil";
                elseif ($type == "error") echo "❌ Terjadi Kesalahan";
                else echo "⚠️ Perhatian";
                ?>
            </div>
            <div class="result-content" id="resultArea"><?php echo htmlspecialchars($hasil); ?></div>
        </div>
        <?php endif; ?>
    </div>

    <script>
        function updateFields() {
            const aksi = document.getElementById('aksi').value;
            const dokGroup = document.getElementById('dokumenGroup');
            const signGroup = document.getElementById('signatureGroup');
            const kunciGroup = document.getElementById('kunciGroup');
            const labelKunci = document.getElementById('labelKunci');
            const kunciInput = document.getElementById('kunci');
            const dokInput = document.getElementById('dokumen');

            if (aksi === 'generate') {
                dokGroup.style.display = 'none';
                signGroup.style.display = 'none';
                kunciGroup.style.display = 'none';
            } else if (aksi === 'sign') {
                dokGroup.style.display = 'block';
                signGroup.style.display = 'none';
                kunciGroup.style.display = 'block';
                labelKunci.innerText = 'Private Key (Untuk Tanda Tangan)';
                kunciInput.placeholder = '-----BEGIN RSA PRIVATE KEY-----';
            } else if (aksi === 'verify') {
                dokGroup.style.display = 'block';
                signGroup.style.display = 'block';
                kunciGroup.style.display = 'block';
                labelKunci.innerText = 'Public Key (Untuk Verifikasi)';
                kunciInput.placeholder = '-----BEGIN PUBLIC KEY-----';
            }
        }
        
        // Run on load to set initial state
        document.addEventListener('DOMContentLoaded', updateFields);
    </script>
</body>
</html>
