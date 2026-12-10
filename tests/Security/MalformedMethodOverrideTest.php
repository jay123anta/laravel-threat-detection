<?php

namespace JayAnta\ThreatDetection\Tests\Security;

use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use JayAnta\ThreatDetection\Http\Middleware\ThreatDetectionMiddleware;
use JayAnta\ThreatDetection\Services\ThreatDetectionService;
use JayAnta\ThreatDetection\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpFoundation\Exception\SuspiciousOperationException;

/**
 * A malformed method override must not stop the request being recorded.
 *
 * Symfony's getMethod() honours X-HTTP-Method-Override on a POST and throws
 * SuspiciousOperationException when the override is not letters. Detection
 * asks every request whether it is a Livewire update, which needs the method;
 * asking through getMethod() let one junk header end detection before
 * anything was written. Registered globally, the middleware runs before the
 * router (which would refuse the request itself), so the attack in the body
 * went unrecorded.
 */
class MalformedMethodOverrideTest extends TestCase
{
    private const INJECTION = "' UNION SELECT password FROM users--";

    protected function setUp(): void
    {
        parent::setUp();

        $this->createThreatLogsTable();
        $this->createExclusionRulesTable();

        config([
            'cache.default' => 'array',
            'threat-detection.enabled' => true,
            'threat-detection.detection_mode' => 'strict',
            'threat-detection.min_confidence' => 0,
            'threat-detection.skip_paths' => [],
            'threat-detection.only_paths' => [],
            'threat-detection.whitelisted_ips' => [],
            'threat-detection.api_route_filtering.enabled' => false,
            'threat-detection.content_paths' => [],
            'threat-detection.notifications.enabled' => false,
            'threat-detection.queue.enabled' => false,
        ]);

        ThreatDetectionService::flushCaches();
    }

    protected function tearDown(): void
    {
        Cache::flush();
        parent::tearDown();
    }

    private function postWithOverride(string $path, string $override): Request
    {
        $request = Request::create($path, 'POST', ['q' => self::INJECTION]);
        $request->headers->set('X-HTTP-Method-Override', $override);

        return $request;
    }

    /** Positive control: the stand-in request really is refused by Symfony. */
    #[Test]
    public function symfony_refuses_the_method_override(): void
    {
        $this->expectException(SuspiciousOperationException::class);

        $this->postWithOverride('/search', 'G3T')->getMethod();
    }

    #[Test]
    public function the_attack_is_recorded_despite_a_malformed_method_override(): void
    {
        $response = $this->app->make(ThreatDetectionMiddleware::class)
            ->handle($this->postWithOverride('/search', 'G3T'), fn () => new Response('OK', 200));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertNotNull(
            DB::table('threat_logs')->where('type', 'like', '%SQL Injection UNION%')->first(),
            'a malformed method override stopped the request being recorded'
        );
    }
}
