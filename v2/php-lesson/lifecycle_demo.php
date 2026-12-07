<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli-server' || ($_SERVER['SERVER_ADDR'] ?? '') !== '127.0.0.1') {
    http_response_code(404);
    exit;
}

header('Content-Type: text/html; charset=UTF-8');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');
header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; "
    . "base-uri 'none'; frame-ancestors 'none'");

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'GET') {
    http_response_code(405);
    header('Allow: GET');
    exit;
}

function escape_html(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function render_page(string $title, string $content): void
{
    $safeTitle = escape_html($title);
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>' . $safeTitle . '</title>'
        . '<style>body{font:16px/1.5 system-ui,sans-serif;max-width:52rem;'
        . 'margin:2rem auto;padding:0 1rem;color:#17212b}a{color:#075985}'
        . 'li{margin:.5rem 0}.notice{border-left:4px solid #47728f;padding:.5rem 1rem;'
        . 'background:#f2f5f8}</style></head><body>'
        . $content
        . '</body></html>';
}

function render_scenario(bool $resetAtBoundary): void
{
    $workerState = 'request-A-marker';
    $steps = [
        'Request A stores an ordinary string marker: ' . $workerState . '.',
        'Request A ends; the conceptual request boundary is reached.',
    ];
    if ($resetAtBoundary) {
        $workerState = '';
        $steps[] = 'The model explicitly clears its state at the boundary.';
    } else {
        $steps[] = 'The model omits the reset at the boundary.';
    }

    $observation = $workerState !== '' ? 'yes' : 'no';
    $steps[] = 'Request B observes leftover state: ' . $observation . '.';
    $items = '';
    foreach ($steps as $step) {
        $items .= '<li>' . escape_html($step) . '</li>';
    }

    $title = $resetAtBoundary ? 'Fixed scenario' : 'Omitted-reset scenario';
    $content = '<h1>' . escape_html($title) . '</h1><ol>' . $items . '</ol>'
        . '<p class="notice">This page simulates both conceptual phases inside one PHP '
        . 'response using ordinary strings. A new real HTTP request does not inherit this '
        . 'variable. This is not a memory-corruption reproduction.</p>'
        . '<p><a href="/">Return to the lesson</a></p>';
    render_page($title, $content);
}

$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
if (!is_string($path)) {
    $path = '/';
}

if ($path === '/') {
    render_page(
        'PHP request-lifecycle security postmortem',
        '<h1>PHP request-lifecycle security postmortem</h1>'
        . '<p>Compare two safe, conceptual scenarios for request-owned state.</p>'
        . '<ul><li><a href="/scenario/unreset">Scenario A: omitted boundary reset</a></li>'
        . '<li><a href="/scenario/fixed">Scenario B: reset at the boundary</a></li></ul>'
        . '<p class="notice">The scenarios run as ordinary strings inside each page response. '
        . 'The server listens on 127.0.0.1 only; no affected PHP build, exploit request, '
        . 'or persistent cross-request state is used.</p>'
        . '<p>Compare what request B observes, then submit your answer with Cyberlab.</p>'
    );
} elseif ($path === '/scenario/unreset') {
    render_scenario(false);
} elseif ($path === '/scenario/fixed') {
    render_scenario(true);
} else {
    http_response_code(404);
    render_page('Not found', '<h1>Not found</h1><p><a href="/">Return to the lesson</a></p>');
}
