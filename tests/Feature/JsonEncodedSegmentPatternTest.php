<?php

namespace JayAnta\ThreatDetection\Tests\Feature;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use JayAnta\ThreatDetection\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Patterns must match what the scanner actually sees, not what was sent.
 *
 * The query string, body and headers are each json_encode()d before any
 * pattern runs, so a `"` in the request reaches the patterns as `\"` and a
 * `\` as `\\`. A pattern that needs a literal double quote next to anything
 * else can therefore never match a request.
 *
 * The PHP object-injection pattern was the worst case. Serialized PHP always
 * quotes the class name, so the pattern had not matched a single request
 * since segments began to be encoded: `O:8:"stdClass"` logged only an
 * incidental "Command Chain Injection" on the `;}` after it, and a namespaced
 * class, the shape of every Laravel gadget chain (Imperva reports
 * Livewire exploitation in 2026 that "contained serialized PHP objects
 * constructed using PHPGGC gadget chains"), logged nothing at all.
 */
class JsonEncodedSegmentPatternTest extends TestCase
{
    private const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
        . '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        config([
            'threat-detection.enabled' => true,
            'threat-detection.detection_mode' => 'balanced',
            'threat-detection.min_confidence' => 0,
            'threat-detection.whitelisted_ips' => [],
            'threat-detection.notifications.enabled' => false,
            'threat-detection.queue.enabled' => false,
            'cache.default' => 'array',
        ]);

        Route::middleware('threat-detect')->group(function () {
            Route::get('/orders', fn () => response('OK', 200));
            Route::post('/orders', fn () => response('OK', 200));
        });
    }

    protected function tearDown(): void
    {
        Cache::flush();
        parent::tearDown();
    }

    /** @return string[] "Label/level" for everything logged */
    private function logged(): array
    {
        return DB::table('threat_logs')
            ->get(['type', 'threat_level'])
            ->map(fn ($r) => preg_replace('/^\[[a-z-]+\] /', '', $r->type) . '/' . $r->threat_level)
            ->all();
    }

    private function browser(array $extra = []): array
    {
        return ['HTTP_USER_AGENT' => self::BROWSER] + $extra;
    }

    /** @return array<string, array{0: string}> */
    public static function serializedObjects(): array
    {
        return [
            'unnamespaced' => ['O:8:"stdClass":1:{s:1:"a";s:1:"b";}'],
            'namespaced' => ['O:40:"Illuminate\Broadcasting\PendingBroadcast":1:{s:6:"events";N;}'],
            'plus-signed property count' => ['O:40:"Illuminate\Broadcasting\PendingBroadcast":+1:{s:6:"events";N;}'],
            'array-wrapped' => ['a:2:{i:7;O:40:"Illuminate\Broadcasting\PendingBroadcast":0:{}i:7;i:7;}'],
        ];
    }

    #[Test]
    #[DataProvider('serializedObjects')]
    public function a_serialized_object_is_logged_from_the_query_string(string $payload): void
    {
        $this->get('/orders?data=' . rawurlencode($payload), $this->browser())->assertStatus(200);

        $this->assertContains('PHP Object Deserialization/high', $this->logged());
    }

    #[Test]
    #[DataProvider('serializedObjects')]
    public function a_serialized_object_is_logged_from_a_form_body(string $payload): void
    {
        $this->post('/orders', ['data' => $payload], $this->browser())->assertStatus(200);

        $this->assertContains('PHP Object Deserialization/high', $this->logged());
    }

    #[Test]
    #[DataProvider('serializedObjects')]
    public function a_serialized_object_is_logged_from_a_json_body(string $payload): void
    {
        $this->postJson('/orders', ['data' => ['nested' => $payload]], $this->browser())->assertStatus(200);

        $this->assertContains('PHP Object Deserialization/high', $this->logged());
    }

    #[Test]
    #[DataProvider('serializedObjects')]
    public function a_serialized_object_is_logged_from_a_header(string $payload): void
    {
        $this->get('/orders', $this->browser(['HTTP_X_DATA' => $payload]))->assertStatus(200);

        $this->assertContains('PHP Object Deserialization/high', $this->logged());
    }

    /** @return string[] labels logged, without the source tag or level */
    private function loggedLabels(): array
    {
        return DB::table('threat_logs')
            ->pluck('type')
            ->map(fn ($t) => preg_replace('/^\[[a-z-]+\] /', '', $t))
            ->all();
    }

    /**
     * Patterns that need a literal double quote beside something else, each
     * with its single-quoted twin as the control: the twin already reaches
     * the pattern intact, the double-quoted form arrives escaped.
     *
     * @return array<string, array{0: string, 1: string}>
     */
    public static function doubleQuotedPayloads(): array
    {
        return [
            'inline JS handler, double' => ['<a onclick="javascript:alert(1)">x</a>', 'Inline JS Event Handler'],
            'inline JS handler, single' => ["<a onclick='javascript:alert(1)'>x</a>", 'Inline JS Event Handler'],
            'superglobal call, double' => ['$_GET["cmd"]($_POST["x"]);', 'RCE Variable Execution'],
            'superglobal call, single' => ["\$_GET['cmd'](\$_POST['x']);", 'RCE Variable Execution'],
            'prototype chain, double' => ['constructor["prototype"]["polluted"]=1', 'Prototype Chain Access'],
            'prototype chain, single' => ["constructor['prototype']['polluted']=1", 'Prototype Chain Access'],
            'boolean tautology, double' => ['x" or "1"="1', 'SQL Boolean Check'],
            'boolean tautology, single' => ["x' or '1'='1", 'SQL Boolean Check'],
        ];
    }

    #[Test]
    #[DataProvider('doubleQuotedPayloads')]
    public function a_payload_needing_a_quote_is_logged_whichever_quote_it_uses(string $payload, string $label): void
    {
        config(['threat-detection.detection_mode' => 'strict']);

        $this->postJson('/orders', ['comment' => $payload], $this->browser())->assertStatus(200);

        $this->assertContains($label, $this->loggedLabels());
    }

    /**
     * Not a quoting problem: a category pre-screen ran 'SQL Boolean Check'
     * only when a SELECT, UNION or similar keyword was also present, which
     * the classic tautologies are not.
     *
     * @return array<string, array{0: string, 1: string}>
     */
    public static function bareTautologies(): array
    {
        return [
            'login bypass in a form field' => ['body', "admin' or 1=1--"],
            'quoted login bypass' => ['body', "admin' or '1'='1"],
            'numeric parameter' => ['query', '1 or 1=1'],
            'boolean probe' => ['query', '5 and 2=2'],
        ];
    }

    #[Test]
    #[DataProvider('bareTautologies')]
    public function a_tautology_is_logged_without_any_other_sql_keyword(string $where, string $payload): void
    {
        $where === 'query'
            ? $this->get('/orders?id=' . rawurlencode($payload), $this->browser())->assertStatus(200)
            : $this->postJson('/orders', ['username' => $payload], $this->browser())->assertStatus(200);

        $this->assertContains('SQL Boolean Check', $this->loggedLabels());
    }

    /** @return array<string, array{0: mixed}> */
    public static function lookalikes(): array
    {
        return [
            'a match score' => ['score 3:2 at half time'],
            'a note with a colon' => ['TODO: fix O:30 later'],
            'a json key named O' => [['O' => 1]],
            'a quoted ratio' => ['the ratio "O:1" is fine'],
            'a header glued to a word' => ['FOO:8:"stdClass":1:{'],
        ];
    }

    #[Test]
    #[DataProvider('lookalikes')]
    public function text_that_only_resembles_a_serialized_object_is_not_logged_as_one(mixed $value): void
    {
        $this->postJson('/orders', ['note' => $value], $this->browser())->assertStatus(200);

        $this->assertNotContains('PHP Object Deserialization/high', $this->logged());
    }
}
