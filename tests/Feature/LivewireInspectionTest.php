<?php

namespace JayAnta\ThreatDetection\Tests\Feature;

use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use JayAnta\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use JayAnta\ThreatDetection\Services\ThreatDetectionService;
use JayAnta\ThreatDetection\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Livewire hydration attacks (CVE-2025-54068) are recorded, while the
 * ordinary Livewire traffic that `skip_paths` keeps out of scanning stays out.
 *
 * Why this check can be precise. Livewire's client builds the `updates` it
 * sends from state that extractData() has already stripped of every
 * synthesizer tuple (js/component.js, js/utils.js), so a tuple — a pair
 * whose second element is `{"s": <synthesizer key>, …}` — never appears in
 * `updates` from a real browser. The 3.6.4 fix (commit ef04be75) stopped a
 * tuple nested in an update value from choosing its own synthesizer, which
 * is the unauthenticated vector. Rémi Matasse and Pierre Martin (Synacktiv,
 * 23/12/2025) chose the `clctn` synthesizer "because it allows instantiating
 * arbitrary classes that take an array as parameter in their constructor",
 * which is what a snapshot forged with a leaked APP_KEY uses. CISA added the
 * CVE to its exploited catalogue on 2026-03-20.
 *
 * Livewire 3 posts to /livewire/update (route `livewire.update`); Livewire 4
 * to /livewire-<8 hex>/update (route `default-livewire.update`, or a custom
 * name ending in `livewire.update`).
 */
class LivewireInspectionTest extends TestCase
{
    private const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
        . '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

    private const INJECTION = 'Livewire Synthesizer Injection (CVE-2025-54068)';

    private const SNAPSHOT_CLASS = 'Livewire Snapshot Class Injection';

    private const SERIALIZED = 'O:40:"Illuminate\Broadcasting\PendingBroadcast":1:{s:6:"events";N;}';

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
            Route::match(['GET', 'POST'], '/livewire/update', fn () => response('OK', 200))->name('livewire.update');
            Route::post('/livewire-1a2b3c4d/update', fn () => response('OK', 200))->name('default-livewire.update');
            Route::post('/tenant/lw/update', fn () => response('OK', 200))->name('tenant.livewire.update');
            Route::post('/orders', fn () => response('OK', 200));
        });
    }

    protected function tearDown(): void
    {
        Cache::flush();
        parent::tearDown();
    }

    // ── helpers ─────────────────────────────────────────────────────────────

    /** A Livewire update body in the shape the client sends. */
    private static function body(array $updates = [], ?array $data = null, array $calls = []): array
    {
        $snapshot = json_encode([
            'data' => $data ?? ['search' => ''],
            'memo' => [
                'id' => 'abc123', 'name' => 'posts.index', 'path' => 'posts', 'method' => 'GET',
                'children' => [], 'scripts' => [], 'assets' => [], 'errors' => [], 'locale' => 'en',
            ],
            'checksum' => str_repeat('a', 64),
        ]);

        return ['_token' => 'csrf', 'components' => [['snapshot' => $snapshot, 'updates' => $updates, 'calls' => $calls]]];
    }

    /** An update whose value carries a tuple naming its own synthesizer. */
    private static function injectedUpdates(): array
    {
        return ['items' => [[['x']], ['s' => 'clctn', 'class' => 'Some\\Gadget']]];
    }

    private function send(string $uri, array $body): void
    {
        $this->postJson($uri, $body, ['HTTP_USER_AGENT' => self::BROWSER])->assertStatus(200);
    }

    /** @return string[] "Label/level" for everything logged, source tag stripped */
    private function logged(): array
    {
        $out = DB::table('threat_logs')
            ->get(['type', 'threat_level'])
            ->map(fn ($r) => preg_replace('/^\[[a-z-]+\] /', '', $r->type) . '/' . $r->threat_level)
            ->all();
        sort($out);

        return $out;
    }

    /** @return string[] raw stored types, source tag included */
    private function types(): array
    {
        return DB::table('threat_logs')->pluck('type')->all();
    }

    // ── attacks are recorded ────────────────────────────────────────────────

    #[Test]
    public function an_update_carrying_a_synthesizer_tuple_is_logged_on_the_skipped_v3_path(): void
    {
        $this->send('/livewire/update', self::body(self::injectedUpdates()));

        $this->assertSame([self::INJECTION . '/high'], $this->logged());
        $this->assertSame(['[livewire] ' . self::INJECTION], $this->types());
    }

    #[Test]
    public function the_same_attack_is_logged_on_the_livewire_4_path(): void
    {
        $this->send('/livewire-1a2b3c4d/update', self::body(self::injectedUpdates()));

        $this->assertSame([self::INJECTION . '/high'], $this->logged());
    }

    #[Test]
    public function the_same_attack_is_logged_on_a_custom_route_named_like_livewire_update(): void
    {
        $this->send('/tenant/lw/update', self::body(self::injectedUpdates()));

        $this->assertContains(self::INJECTION . '/high', $this->logged());
    }

    #[Test]
    public function the_same_attack_is_logged_when_the_middleware_is_global_and_no_route_matches(): void
    {
        $this->app->make(Kernel::class)->pushMiddleware(ThreatDetectionMiddleware::class);

        // No route serves this hash, so only the global middleware sees it,
        // before routing: the path is all it has to go on.
        $this->postJson('/livewire-9f9f9f9f/update', self::body(self::injectedUpdates()), ['HTTP_USER_AGENT' => self::BROWSER]);

        $this->assertSame([self::INJECTION . '/high'], $this->logged());
    }

    #[Test]
    public function the_same_attack_is_logged_when_the_middleware_is_global_and_the_path_is_percent_encoded(): void
    {
        $this->app->make(Kernel::class)->pushMiddleware(ThreatDetectionMiddleware::class);

        // The router decodes the path before matching, so this reaches
        // Livewire; the raw path is what a global middleware is handed.
        $this->postJson('/livewire-9f9f9f9f/upd%61te', self::body(self::injectedUpdates()), ['HTTP_USER_AGENT' => self::BROWSER]);

        $this->assertSame([self::INJECTION . '/high'], $this->logged());
    }

    #[Test]
    public function an_update_tuple_with_its_keys_in_reverse_order_is_logged(): void
    {
        // Livewire's own test is count 2 with an `s` under key 1, and it
        // destructures [$value, $meta] by key, so the order keys arrive in
        // does not stop the tuple being hydrated.
        $this->send('/livewire/update', self::body([
            'items' => [1 => ['s' => 'clctn', 'class' => 'Some\\Gadget'], 0 => [['x']]],
        ]));

        $this->assertSame([self::INJECTION . '/high'], $this->logged());
    }

    #[Test]
    public function a_forged_snapshot_tuple_with_its_keys_in_reverse_order_is_logged(): void
    {
        $this->send('/livewire/update', self::body([], [
            'items' => [1 => ['s' => 'clctn', 'class' => 'GuzzleHttp\\Psr7\\FnStream'], 0 => []],
        ]));

        $this->assertSame([self::SNAPSHOT_CLASS . '/high'], $this->logged());
    }

    #[Test]
    public function a_forged_snapshot_naming_a_non_collection_class_under_clctn_is_logged(): void
    {
        $this->send('/livewire/update', self::body([], [
            'items' => [[], ['s' => 'clctn', 'class' => 'GuzzleHttp\\Psr7\\FnStream']],
        ]));

        $this->assertSame([self::SNAPSHOT_CLASS . '/high'], $this->logged());
    }

    #[Test]
    public function a_serialized_object_in_a_livewire_update_is_logged(): void
    {
        $this->send('/livewire/update', self::body(['payload' => self::SERIALIZED]));

        $this->assertSame(['[livewire] PHP Object Deserialization'], $this->types());
        $this->assertSame(['PHP Object Deserialization/high'], $this->logged());
    }

    #[Test]
    public function a_serialized_object_in_a_call_parameter_is_logged(): void
    {
        $this->send('/livewire/update', self::body([], null, [['path' => '', 'method' => 'save', 'params' => [self::SERIALIZED]]]));

        $this->assertSame(['PHP Object Deserialization/high'], $this->logged());
    }

    #[Test]
    public function a_serialized_object_in_the_snapshot_data_is_logged(): void
    {
        $this->send('/livewire/update', self::body([], ['payload' => self::SERIALIZED]));

        $this->assertSame(['PHP Object Deserialization/high'], $this->logged());
    }

    /** @return array<string, array{0: string}> */
    public static function updatePathsWithoutARoute(): array
    {
        return [
            'Livewire 3' => ['/livewire/update'],
            'Livewire 4' => ['/livewire-9f9f9f9f/update'],
            'Livewire 3 under a prefix' => ['/app/livewire/update'],
            'Livewire 4 under a prefix' => ['/app/livewire-9f9f9f9f/update'],
            'Livewire 3, percent-encoded' => ['/livewire/upd%61te'],
            'Livewire 4, percent-encoded' => ['/livewire-9f9f9f9f/upd%61te'],
            'first segment percent-encoded' => ['/%6civewire/update'],
        ];
    }

    #[Test]
    #[DataProvider('updatePathsWithoutARoute')]
    public function an_update_path_is_recognised_before_any_route_is_resolved(string $path): void
    {
        // Global middleware runs before routing, so the path is all there is.
        $request = Request::create($path, 'POST', ['components' => [[]]]);

        $this->assertTrue($this->app->make(ThreatDetectionService::class)->livewire()->isUpdateRequest($request));
    }

    #[Test]
    public function a_livewire_attack_is_logged_in_relaxed_mode(): void
    {
        config(['threat-detection.detection_mode' => 'relaxed']);

        $this->send('/livewire/update', self::body(self::injectedUpdates()));

        $this->assertSame([self::INJECTION . '/high'], $this->logged());
    }

    // ── configuration ───────────────────────────────────────────────────────

    #[Test]
    public function inspection_can_be_switched_off(): void
    {
        config(['threat-detection.livewire.inspect' => false]);

        $this->send('/livewire/update', self::body(self::injectedUpdates()));

        $this->assertSame([], $this->logged());
    }

    #[Test]
    public function switching_inspection_off_holds_when_livewire_paths_are_scanned(): void
    {
        config(['threat-detection.livewire.inspect' => false, 'threat-detection.skip_paths' => []]);

        $this->send('/livewire/update', self::body(self::injectedUpdates()));

        foreach ($this->types() as $type) {
            $this->assertStringNotContainsString('Livewire', $type);
        }
    }

    #[Test]
    public function inspection_defaults_on_when_the_published_config_has_no_livewire_key(): void
    {
        // A config published from 1.9.0 or earlier has no `livewire` block.
        $config = config('threat-detection');
        unset($config['livewire']);
        config(['threat-detection' => $config]);

        $this->send('/livewire/update', self::body(self::injectedUpdates()));

        $this->assertSame([self::INJECTION . '/high'], $this->logged());
    }

    #[Test]
    public function the_shipped_config_skips_the_livewire_4_endpoint_and_inspects_it(): void
    {
        $shipped = require __DIR__ . '/../../config/threat-detection.php';

        $this->assertContains('livewire-*/*', $shipped['skip_paths']);
        $this->assertTrue($shipped['livewire']['inspect']);
    }

    // ── what is not inspected ───────────────────────────────────────────────

    #[Test]
    public function a_get_request_to_the_update_path_is_not_inspected(): void
    {
        $this->json('GET', '/livewire/update', self::body(self::injectedUpdates()), ['HTTP_USER_AGENT' => self::BROWSER])
            ->assertStatus(200);

        $this->assertSame([], $this->logged());
    }

    #[Test]
    public function a_components_field_on_an_unrelated_path_is_not_inspected(): void
    {
        $this->send('/orders', self::body(self::injectedUpdates()));

        foreach ($this->types() as $type) {
            $this->assertStringNotContainsString('Livewire', $type);
        }
    }

    #[Test]
    public function with_livewire_paths_unskipped_each_label_is_logged_once(): void
    {
        config(['threat-detection.skip_paths' => []]);

        $this->send('/livewire/update', self::body(self::injectedUpdates() + ['payload' => self::SERIALIZED]));

        $types = array_count_values($this->types());
        $this->assertSame(1, $types['[livewire] ' . self::INJECTION] ?? 0);
        $this->assertSame(1, $types['[middleware] PHP Object Deserialization'] ?? 0);
        $this->assertArrayNotHasKey('[livewire] PHP Object Deserialization', $types, 'logged twice under two sources');
    }

    #[Test]
    public function with_livewire_paths_unskipped_a_serialized_call_parameter_is_logged_once(): void
    {
        config(['threat-detection.skip_paths' => []]);

        $this->send('/livewire/update', self::body([], null, [['path' => '', 'method' => 'save', 'params' => [self::SERIALIZED]]]));

        $types = array_count_values($this->types());
        $this->assertSame(1, $types['[middleware] PHP Object Deserialization'] ?? 0);
        $this->assertArrayNotHasKey('[livewire] PHP Object Deserialization', $types, 'logged twice under two sources');
    }

    /** @return array<string, array{0: array}> */
    public static function malformedBodies(): array
    {
        $deep = 'leaf';
        for ($i = 0; $i < 100; $i++) {
            $deep = [$deep];
        }

        return [
            'components is a string' => [['components' => 'x']],
            'components holds scalars' => [['components' => [1, 'two', null]]],
            'snapshot is not JSON' => [['components' => [['snapshot' => '{not json', 'updates' => [], 'calls' => []]]]],
            'snapshot is 200 KB' => [self::body([], ['blob' => str_repeat('a', 200 * 1024)])],
            'updates nested 100 deep' => [self::body(['deep' => $deep])],
            'ten thousand updates' => [self::body(array_fill_keys(array_map(fn ($i) => "k$i", range(1, 10000)), 'v'))],
            'calls is a string' => [['components' => [['snapshot' => '{}', 'updates' => [], 'calls' => 'x']]]],
        ];
    }

    #[Test]
    #[DataProvider('malformedBodies')]
    public function malformed_or_oversized_livewire_bodies_never_break_the_request(array $body): void
    {
        Log::spy();

        $this->send('/livewire/update', $body);

        $this->assertSame([], $this->logged());
        Log::shouldNotHaveReceived('error');
    }

    // ── ordinary traffic stays unlogged ─────────────────────────────────────

    /** @return array<string, array{0: array}> */
    public static function ordinaryLivewireTraffic(): array
    {
        return [
            'typing in wire:model' => [self::body(['search' => 'hello'])],
            'a form object field' => [self::body(['form.email' => 'a@example.com'])],
            'an action call' => [self::body([], null, [['path' => '', 'method' => 'save', 'params' => [1]]])],
            'a removal marker' => [self::body(['items.3' => '__rm__'])],
            'a selection list' => [self::body(['selected' => [1, 2, 3]])],
            'a pair whose second element is not a synthesizer' => [self::body(['pair' => ['x', ['s' => 'small']]])],
            'a filter object with an s key' => [self::body(['filters' => ['s' => 'arr', 'q' => 1]])],
            'a three-item list with an s key in the middle' => [self::body(['rows' => ['a', ['s' => 'str'], 'b']])],
            'SQL typed by a user' => [self::body(['search' => "1' UNION SELECT name FROM users"])],
            'a snapshot full of legitimate tuples' => [self::body(['search' => 'x'], [
                'posts' => [[], ['s' => 'arr']],
                'post' => [null, ['s' => 'mdl', 'class' => 'App\\Models\\Post', 'key' => 1]],
                'tags' => [[], ['s' => 'clctn', 'class' => 'Illuminate\\Support\\Collection']],
                'rows' => [[], ['s' => 'clctn', 'class' => 'Illuminate\\Database\\Eloquent\\Collection']],
                'comments' => [[], ['s' => 'elcln', 'class' => 'Illuminate\\Database\\Eloquent\\Collection', 'modelClass' => 'App\\Models\\Comment']],
                'mine' => [[], ['s' => 'clctn', 'class' => 'App\\Support\\PostCollection']],
                'form' => [['title' => 'x'], ['s' => 'form', 'class' => 'App\\Livewire\\Forms\\PostForm']],
                'status' => ['draft', ['s' => 'enm', 'class' => 'App\\Enums\\Status']],
                'at' => ['2026-12-10T00:00:00+00:00', ['s' => 'cbn', 'type' => 'carbon']],
            ])],
        ];
    }

    #[Test]
    #[DataProvider('ordinaryLivewireTraffic')]
    public function ordinary_livewire_3_traffic_is_not_logged(array $body): void
    {
        $this->send('/livewire/update', $body);

        $this->assertSame([], $this->logged());
    }

    #[Test]
    #[DataProvider('ordinaryLivewireTraffic')]
    public function ordinary_livewire_4_traffic_is_not_logged(array $body): void
    {
        $this->send('/livewire-1a2b3c4d/update', $body);

        $this->assertSame([], $this->logged());
    }
}
