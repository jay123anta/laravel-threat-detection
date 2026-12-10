<?php

namespace JayAnta\ThreatDetection\Tests\Feature;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use JayAnta\ThreatDetection\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

/**
 * Credentials must not reach the threat log in cleartext under the two
 * spellings the redactor did not recognise.
 *
 * A dotted name. Livewire names a form object's fields `form.password`, and
 * sends a change to one as `{"updates": {"form.password": "…"}}`. Key matching
 * was exact against a normalised name, with `_` as the only prefix separator,
 * so `form_password` was masked and `form.password` was stored as typed.
 *
 * JSON carried inside a string. A Livewire snapshot is a JSON document sent
 * as one string field, and the component state in it holds every public
 * property, a login form's password included. The redactor walked arrays,
 * never looked inside strings, and so stored it whole.
 *
 * Either one was enough to write a user's password into the log the moment
 * anything else in the same request was detected. On Livewire 4 that needs
 * no configuration: its update endpoint is /livewire-<hash>/update, which the
 * shipped `livewire/*` skip does not cover. Same class as GHSA-6gg9-q48h-56vx
 * (CWE-532).
 */
class DottedAndEmbeddedCredentialRedactionTest extends TestCase
{
    private const BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
        . '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

    /** Something every request carries so that a row is written. */
    private const ATTACK = "1' UNION SELECT name FROM users--";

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
            Route::post('/orders', fn () => response('OK', 200));
            Route::post('/livewire-1a2b3c4d/update', fn () => response('OK', 200));
        });
    }

    protected function tearDown(): void
    {
        Cache::flush();
        parent::tearDown();
    }

    private function storedPayload(): string
    {
        // One row per detected type; every row stores the same payload.
        $payloads = DB::table('threat_logs')->pluck('payload');
        $this->assertNotEmpty($payloads->all(), 'the request was expected to be logged');

        return $payloads->implode("\n");
    }

    private function submit(string $uri, array $body): void
    {
        $this->postJson($uri, $body, ['HTTP_USER_AGENT' => self::BROWSER])->assertStatus(200);
    }

    #[Test]
    public function a_credential_under_a_dotted_name_is_not_stored_in_cleartext(): void
    {
        $this->submit('/orders', ['form.password' => 'hunter2', 'q' => self::ATTACK]);

        $payload = $this->storedPayload();
        $this->assertStringNotContainsString('hunter2', $payload);
        $this->assertStringContainsString('[REDACTED]', $payload);
    }

    #[Test]
    public function a_credential_under_an_underscore_prefixed_name_is_not_stored(): void
    {
        $this->submit('/orders', ['form_password' => 'hunter2', 'q' => self::ATTACK]);

        $this->assertStringNotContainsString('hunter2', $this->storedPayload());
    }

    #[Test]
    public function a_credential_inside_a_json_encoded_string_is_not_stored(): void
    {
        $this->submit('/orders', [
            'snapshot' => json_encode(['data' => ['email' => 'a@example.com', 'password' => 'hunter2']]),
            'q' => self::ATTACK,
        ]);

        $payload = $this->storedPayload();
        $this->assertStringNotContainsString('hunter2', $payload);
        $this->assertStringContainsString('a@example.com', $payload, 'only the credential is masked');
    }

    #[Test]
    public function a_credential_inside_truncated_json_in_a_string_is_not_stored(): void
    {
        // Cut mid-document, the way a size cap or a broken client leaves it:
        // not valid JSON, so it cannot be decoded and walked.
        $this->submit('/orders', [
            'snapshot' => '{"data":{"title":"Hi","password":"hunter2","x":"',
            'q' => self::ATTACK,
        ]);

        $payload = $this->storedPayload();
        $this->assertStringNotContainsString('hunter2', $payload);
        $this->assertStringContainsString('Hi', $payload, 'only the credential is masked');
    }

    #[Test]
    public function a_credential_cut_off_inside_its_own_value_is_not_stored(): void
    {
        $this->submit('/orders', [
            'snapshot' => '{"data":{"title":"Hi","password":"hunter2',
            'q' => self::ATTACK,
        ]);

        $this->assertStringNotContainsString('hunter2', $this->storedPayload());
    }

    #[Test]
    public function a_numeric_credential_inside_a_json_encoded_string_is_not_stored(): void
    {
        // Only a decoded document can mask a value that is not a JSON string.
        $this->submit('/orders', [
            'snapshot' => json_encode(['data' => ['title' => 'Hi', 'password' => 84736291]]),
            'q' => self::ATTACK,
        ]);

        $this->assertStringNotContainsString('84736291', $this->storedPayload());
    }

    #[Test]
    public function a_credential_inside_a_json_array_in_a_string_is_not_stored(): void
    {
        $this->submit('/orders', [
            'rows' => json_encode([['email' => 'a@example.com', 'password' => 'hunter2']]),
            'q' => self::ATTACK,
        ]);

        $payload = $this->storedPayload();
        $this->assertStringNotContainsString('hunter2', $payload);
        $this->assertStringContainsString('a@example.com', $payload, 'only the credential is masked');
    }

    #[Test]
    public function a_credential_in_json_text_nested_inside_truncated_json_is_not_stored(): void
    {
        // The inner document's quotes arrive escaped, one level down.
        $this->submit('/orders', [
            'snapshot' => '{"data":{"blob":"{\\"password\\":\\"hunter2\\",\\"x\\":1}","x":"',
            'q' => self::ATTACK,
        ]);

        $this->assertStringNotContainsString('hunter2', $this->storedPayload());
    }

    #[Test]
    public function a_credential_under_a_qualified_name_in_truncated_json_is_not_stored(): void
    {
        $this->submit('/orders', [
            'snapshot' => '{"data":{"form.password":"hunter2","x":"',
            'q' => self::ATTACK,
        ]);

        $this->assertStringNotContainsString('hunter2', $this->storedPayload());
    }

    #[Test]
    public function a_credential_holding_an_escape_sequence_in_truncated_json_is_not_stored(): void
    {
        // é is the JSON escape for é: masking must not stop at its backslash.
        $this->submit('/orders', [
            'snapshot' => '{"data":{"password":"hun\\u00e9ter2-tail","x":"',
            'q' => self::ATTACK,
        ]);

        $this->assertStringNotContainsString('ter2-tail', $this->storedPayload());
    }

    #[Test]
    public function a_livewire_update_carrying_a_password_is_stored_redacted(): void
    {
        $snapshot = json_encode([
            'data' => [
                'form' => [
                    ['email' => 'a@example.com', 'password' => 'hunter2'],
                    ['s' => 'form', 'class' => 'App\\Livewire\\Forms\\LoginForm'],
                ],
            ],
            'memo' => ['id' => 'abc', 'name' => 'login'],
            'checksum' => str_repeat('a', 64),
        ]);

        // Livewire's update path is skipped, so what gets such a request
        // stored is a hydration attack riding along with the password.
        $this->submit('/livewire-1a2b3c4d/update', [
            '_token' => 'csrf',
            'components' => [[
                'snapshot' => $snapshot,
                'updates' => [
                    'form.password' => 'hunter2',
                    'items' => [[['x']], ['s' => 'clctn', 'class' => 'Some\\Gadget']],
                ],
                'calls' => [],
            ]],
        ]);

        $this->assertStringNotContainsString('hunter2', $this->storedPayload());
    }

    #[Test]
    public function a_livewire_update_is_stored_redacted_when_livewire_paths_are_scanned(): void
    {
        // An operator who removes the Livewire skip gets the general scan on
        // every update, and anything it matches stores the whole body.
        config(['threat-detection.skip_paths' => []]);

        $snapshot = json_encode(['data' => ['form' => [['password' => 'hunter2'], ['s' => 'form', 'class' => 'App\\Livewire\\Forms\\LoginForm']]]]);

        $this->submit('/livewire-1a2b3c4d/update', [
            '_token' => 'csrf',
            'components' => [[
                'snapshot' => $snapshot,
                'updates' => ['form.password' => 'hunter2', 'form.email' => self::ATTACK],
                'calls' => [],
            ]],
        ]);

        $this->assertStringNotContainsString('hunter2', $this->storedPayload());
    }

    #[Test]
    public function a_dotted_name_that_only_contains_a_sensitive_word_is_kept(): void
    {
        $this->submit('/orders', ['form.password_hint' => 'my dog', 'q' => self::ATTACK]);

        $this->assertStringContainsString('my dog', $this->storedPayload());
    }

    #[Test]
    public function json_in_a_string_without_credentials_is_stored_byte_for_byte(): void
    {
        $snapshot = '{"data":{"title":"Hi"},  "memo":{"name":"post"}}';

        $this->submit('/orders', ['snapshot' => $snapshot, 'q' => self::ATTACK]);

        // Stored as part of the JSON-encoded body, so compare the encoded form.
        $this->assertStringContainsString(
            substr(json_encode($snapshot, JSON_UNESCAPED_SLASHES), 1, -1),
            $this->storedPayload()
        );
    }
}
