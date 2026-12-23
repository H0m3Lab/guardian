<?php
/* Guardian: proxy from the Unraid web UI (already behind the Unraid login) to the daemon's root-only unix socket.
 * GET: allowlisted read paths only. POST: allowlisted Settings actions only, with Unraid's CSRF token (checked here
 * as well as by Unraid), body passed as a JSON string; the daemon validates everything again.
 * DR actions (dr-prepare, dr-start): the body is BUILT HERE from fixed choices and short typed text; nothing from the
 * browser is passed through as is. */
header('Content-Type: application/json');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

// --- Helpers: refuse a request, or pass it to the daemon ---
// ug_fail: answer with an error and stop.
function ug_fail($code, $msg) { http_response_code($code); echo json_encode(['error' => $msg]); exit; }

// ug_call: send one request to the daemon and pass its status and JSON on unchanged. Ends the script. $path is always
// built from the fixed lists below.
function ug_call($method, $path, $body = null, $timeout = 30) {
  $ch = curl_init('http://guardian' . $path);
  $opt = [CURLOPT_UNIX_SOCKET_PATH => '/var/run/guardian.sock', CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => $timeout];
  if ($method === 'POST') {
    $opt[CURLOPT_POST] = true;
    $opt[CURLOPT_POSTFIELDS] = $body;
    $opt[CURLOPT_HTTPHEADER] = ['Content-Type: application/json'];
  }
  curl_setopt_array($ch, $opt);
  $out = curl_exec($ch);
  $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
  curl_close($ch);
  // no answer (daemon stopped, or slower than $timeout): say so in JSON, the pages show the text
  if ($out === false || $code === 0) {
    http_response_code(503);
    echo '{"error":"Guardian daemon is not running on this server","daemon":false}';
    exit;
  }
  http_response_code($code);
  echo $out;
  exit;
}

// --- GET: read-only pages data ---
$method = $_SERVER['REQUEST_METHOD'];
if ($method === 'GET') {
  $allowed = ['status' => '/v1/status', 'power' => '/v1/power', 'config' => '/v1/config', 'pairing' => '/v1/pairing',
              'versions' => '/v1/versions', 'export' => '/v1/export', 'dr' => '/v1/dr', 'drlog' => '/v1/dr/log'];
  // Only the names in the list reach the daemon, never a path from the browser. (untested)
  $p = $_GET['p'] ?? 'status';
  if (!is_string($p) || !isset($allowed[$p])) ug_fail(400, 'unknown path');
  $q = [];
  if ($p === 'power') {
    // /D in these patterns: without it, $ also accepts a line break at the end
    $srv = $_GET['server'] ?? '';
    if (!is_string($srv) || !preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D', $srv)) ug_fail(400, 'bad server');
    $q['server'] = $srv;
    $q['hours'] = max(1, min(168, intval($_GET['hours'] ?? 24)));
  }
  if ($p === 'drlog') {
    $id = $_GET['id'] ?? '';
    if (!is_string($id) || !preg_match('/^a-[0-9a-f]{12}$/D', $id)) ug_fail(400, 'bad id');
    $q['id'] = $id;
  }
  ug_call('GET', $allowed[$p] . ($q ? '?' . http_build_query($q) : ''));
}
// --- POST: changes ---
// Order of checks: other site, token, then the action name and its fields. (untested in this repository)
if ($method === 'POST') {
  // a page of another site is refused even if it knew the token: browsers set this header themselves, page scripts
  // cannot change it. Browsers leave it out over plain http; then only the token check below protects.
  if (!in_array($_SERVER['HTTP_SEC_FETCH_SITE'] ?? 'same-origin', ['same-origin', 'none'], true)) ug_fail(403, 'cross-site request');
  // Stops requests forged by another site: the token must match Unraid's own. No readable token = refused.
  $var = @parse_ini_file('/var/local/emhttp/var.ini');
  $token = $_POST['ug_token'] ?? '';   // the page sends Unraid's token here too: Unraid 7.4 removes csrf_token after its own check
  if (!$var || empty($var['csrf_token']) || !is_string($token) || !hash_equals($var['csrf_token'], $token)) ug_fail(403, 'invalid csrf token');
  $actions = ['config', 'credential', 'peer-preview', 'peer-add', 'peer-remove', 'import-preview', 'import-apply', 'restore'];
  $a = $_POST['action'] ?? '';
  // DR preview: every field must be one of the fixed choices
  if ($a === 'dr-prepare') {
    $act = $_POST['dr_action'] ?? ''; $mode = $_POST['mode'] ?? ''; $force = $_POST['force'] ?? '';
    if (!in_array($act, ['drill', 'promote-dry-run', 'promote', 'demote'], true)) ug_fail(400, 'unknown DR action');
    if (!in_array($mode, ['', 'planned', 'emergency'], true)) ug_fail(400, 'bad mode');
    if (!in_array($force, ['', '1'], true)) ug_fail(400, 'bad force');
    $b = ['action' => $act, 'force' => $force === '1'];
    if ($mode !== '') $b['mode'] = $mode;
    ug_call('POST', '/v1/action/dr-prepare', json_encode($b), 90);
  }
  // DR start: the one-time code of the preview plus the typed confirmations (short plain text; the daemon compares them)
  if ($a === 'dr-start') {
    $nonce = $_POST['nonce'] ?? '';
    if (!is_string($nonce) || !preg_match('/^n-[0-9a-f]{32}$/D', $nonce)) ug_fail(400, 'bad nonce');
    $confirm = [];
    foreach (['name', 'force', 'unconfirmed', 'nosync', 'override'] as $k) {
      if (!isset($_POST['c_' . $k])) continue;
      $v = $_POST['c_' . $k];
      if (!is_string($v) || !preg_match('/^[\x20-\x7e]{0,64}$/D', $v)) ug_fail(400, 'bad confirmation text');
      $confirm[$k] = $v;
    }
    ug_call('POST', '/v1/action/dr-start', json_encode(['nonce' => $nonce, 'confirm' => (object)$confirm]), 90)   /* longer than the daemon's own limit: never "not running" for an action that did start */;
  }
  if (in_array($a, ['schedule-on', 'schedule-off', 'schedule-pause', 'schedule-resume'], true)) {
    // DR schedule switch (M3b): only the typed server name travels; the daemon checks it
    $c = $_POST['confirm'] ?? '';
    if (!is_string($c) || !preg_match('/^[\x20-\x7e]{0,64}$/D', $c)) ug_fail(400, 'bad confirmation text');
    ug_call('POST', '/v1/action/' . $a, json_encode(['confirm' => $c]));
  }
  // Settings actions: the JSON body goes on as it is, up to 256 KB; the daemon checks every field
  if (!is_string($a) || !in_array($a, $actions, true)) ug_fail(400, 'unknown action');
  $body = $_POST['body'] ?? '';
  if (!is_string($body) || strlen($body) > 262144) ug_fail(413, 'request too large');
  json_decode($body);
  if (json_last_error() !== JSON_ERROR_NONE) ug_fail(400, 'body is not JSON');
  ug_call('POST', '/v1/action/' . $a, $body);
}
ug_fail(405, 'method not allowed');
