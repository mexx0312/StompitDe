<?php
// Kontaktformular stoMP IT – versendet nur eine E-Mail, speichert keine Nachrichten.
declare(strict_types=1);

const TO   = 'info@stompit.de';
const FROM = 'kontakt@stompit.de';   // Absender: Adresse der eigenen Domain (SPF/Zustellbarkeit)

function page(int $code, string $title, string $text): never {
    http_response_code($code);
    header('Content-Type: text/html; charset=utf-8');
    header('X-Robots-Tag: noindex');
    header('Referrer-Policy: no-referrer');
    $t = htmlspecialchars($title, ENT_QUOTES); $m = htmlspecialchars($text, ENT_QUOTES);
    echo '<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
       . '<meta name="robots" content="noindex"><title>' . $t . ' – stoMP IT</title>'
       . '<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#42454b;color:#f3efe8;font:1.0625rem/1.7 Inter,system-ui,sans-serif;padding:20px}'
       . '.b{max-width:520px;border:1.5px solid rgba(243,239,232,.42);border-radius:18px;padding:40px 32px;background:rgba(0,0,0,.23);text-align:center}'
       . 'h1{font-size:1.6rem;margin:0 0 12px}a{color:#17181a;background:#ff6a13;padding:12px 24px;border-radius:6px;text-decoration:none;font-weight:600;display:inline-block;margin-top:16px}</style></head>'
       . '<body><div class="b"><h1>' . $t . '</h1><p>' . $m . '</p><a href="index.html#kontakt">Zurück zur Startseite</a></div></body></html>';
    exit;
}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Location: index.html#kontakt', true, 303);
    exit;
}

// Honeypot: Feld muss leer bleiben. Bots bekommen scheinbar Erfolg, es wird nichts gesendet.
if (trim((string)($_POST['website'] ?? '')) !== '') {
    page(200, 'Danke!', 'Deine Nachricht ist angekommen.');
}

// Zeitcheck: Zeitstempel wird per JS beim Laden gesetzt; zu schnelles Absenden = Bot.
$t = (int)($_POST['t'] ?? 0);
if ($t > 0 && (time() - intdiv($t, 1000)) < 3) {
    page(200, 'Danke!', 'Deine Nachricht ist angekommen.');
}

$name = trim((string)($_POST['name'] ?? ''));
$mail = trim((string)($_POST['email'] ?? ''));
$msg  = trim((string)($_POST['message'] ?? ''));
$ok   = isset($_POST['consent']);

// Zeilenumbrüche in Einzeilern verbieten (Header-Injection)
if (preg_match('/[\r\n]/', $name . $mail)) {
    page(400, 'Ungültige Eingabe', 'Bitte prüfe deine Angaben.');
}
if ($name === '' || mb_strlen($name) > 100
    || !filter_var($mail, FILTER_VALIDATE_EMAIL) || mb_strlen($mail) > 200
    || mb_strlen($msg) < 10 || mb_strlen($msg) > 5000 || !$ok) {
    page(400, 'Angaben unvollständig', 'Bitte fülle alle Felder aus, gib eine gültige E-Mail-Adresse an und stimme der Datenverarbeitung zu.');
}

// Einfaches Limit: eine Nachricht pro IP alle 60 Sekunden (nur Hash der IP, als leere Datei im Temp-Ordner).
$ip   = $_SERVER['REMOTE_ADDR'] ?? '';
$lock = sys_get_temp_dir() . '/stompit_' . hash('sha256', $ip . 'stompit') . '.lock';
if (is_file($lock) && (time() - (int)filemtime($lock)) < 60) {
    page(429, 'Bitte kurz warten', 'Du hast gerade erst eine Nachricht gesendet. Bitte versuche es in einer Minute erneut.');
}
@touch($lock);
// alte Lock-Dateien aufräumen
foreach (glob(sys_get_temp_dir() . '/stompit_*.lock') ?: [] as $f) {
    if (time() - (int)@filemtime($f) > 3600) { @unlink($f); }
}

$subject = '=?UTF-8?B?' . base64_encode('Kontaktformular stompit.de: ' . mb_substr($name, 0, 60)) . '?=';
$body = "Neue Nachricht über das Kontaktformular auf stompit.de\n\n"
      . "Name:   $name\nE-Mail: $mail\n\n$msg\n";
$headers = [
    'From'         => FROM,
    'Reply-To'     => $mail,
    'MIME-Version' => '1.0',
    'Content-Type' => 'text/plain; charset=UTF-8',
    'X-Mailer'     => 'stompit-kontakt',
];

if (!mail(TO, $subject, $body, $headers, '-f' . FROM)) {
    @unlink($lock);
    page(500, 'Senden fehlgeschlagen', 'Das hat leider nicht geklappt. Schreib uns bitte direkt an info@stompit.de.');
}
page(200, 'Danke!', 'Deine Nachricht ist angekommen. Ich melde mich so schnell wie möglich bei dir.');
