<?php

namespace JayAnta\ThreatDetection\Services;

use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use JayAnta\ThreatDetection\Support\LogsQuietly;

/**
 * Recognises Livewire hydration attacks in a Livewire update request.
 *
 * Narrow by design. `skip_paths` keeps Livewire traffic out of the general
 * scan because it is full of what users type; this looks only at the parts
 * of the request that hydration attacks tamper with, so it can run on that
 * skipped path without bringing the noise back.
 *
 * - A synthesizer tuple in `updates` (CVE-2025-54068). Livewire's client
 *   builds `updates` from state extractData() has stripped of every tuple,
 *   so one there was not sent by Livewire. Before 3.6.4 a tuple nested in an
 *   update value chose its own synthesizer — the unauthenticated vector.
 * - A `clctn` tuple in the snapshot naming a class that is not a collection.
 *   `clctn` instantiates the named class with an array (Synacktiv), and a
 *   snapshot only carries a forged one past the checksum when the attacker
 *   holds the APP_KEY — so this one is worth reading as "rotate the key".
 * - A serialized PHP object in any value, when the general scan is not
 *   already looking at this request.
 *
 * Reads only what the request carries. It never autoloads or reflects on a
 * class it is given: naming a class is what the attack does, and the
 * detector must not be the thing that loads it.
 */
final class LivewireInspector
{
    use LogsQuietly;

    /** Synthesizer keys shipped by Livewire 3.6 and 4.4 (identical sets). */
    public const SYNTH_KEYS = [
        'arr', 'clctn', 'std', 'str', 'int', 'float', 'enm', 'cbn',
        'mdl', 'elmdl', 'elcln', 'elcl', 'form', 'fil', 'wrbl',
    ];

    public const LABEL_UPDATE_INJECTION = 'Livewire Synthesizer Injection (CVE-2025-54068)';

    public const LABEL_SNAPSHOT_CLASS = 'Livewire Snapshot Class Injection';

    private const LABEL_SERIALIZED = 'PHP Object Deserialization';

    /** v3 default, v4 default (/livewire-<hash>/update), and either under a prefix. */
    private const UPDATE_PATHS = ['livewire/update', 'livewire-*/update', '*/livewire/update', '*/livewire-*/update'];

    private const MAX_COMPONENTS = 50;

    private const MAX_DEPTH = 32;

    private const MAX_NODES = 5000;

    private const MAX_SNAPSHOT_BYTES = 65536;

    /** The general scanner reads 8,000 bytes of a segment; a value gets no more. */
    private const MAX_STRING_BYTES = 8000;

    /**
     * A POST to Livewire's update endpoint that carries components.
     *
     * The route name is checked first — Livewire names its route
     * `livewire.update` (v3) or `default-livewire.update` (v4), and a custom
     * one must end in `livewire.update` for Livewire to find it. Without a
     * resolved route (middleware registered globally runs before routing),
     * the default paths are recognised on their own, in either spelling:
     * the router matches the decoded path, so `/livewire/upd%61te` reaches
     * Livewire too.
     *
     * The real method, not getMethod(): this runs on every scanned request,
     * and getMethod() throws on a malformed X-HTTP-Method-Override, which
     * would end detection for the whole request.
     */
    public function isUpdateRequest(Request $request): bool
    {
        if ($request->getRealMethod() !== 'POST') {
            return false;
        }

        $route = $request->route();
        $byRoute = $route instanceof Route && str_ends_with((string) $route->getName(), 'livewire.update');

        if (!$byRoute && !$this->isUpdatePath($request)) {
            return false;
        }

        return is_array($request->input('components'));
    }

    /**
     * @return list<array{0: string, 1: string, 2: string}> [label, level, source]
     */
    public function inspect(Request $request, bool $includeSerialized): array
    {
        try {
            return $this->findings($request, $includeSerialized);
        } catch (\Throwable $e) {
            // An optional check must never cost the request its other evidence.
            self::logQuietly('error', 'Threat detection: Livewire inspection failed: ' . $e->getMessage());

            return [];
        }
    }

    private function isUpdatePath(Request $request): bool
    {
        $spellings = array_unique([ltrim($request->path(), '/'), ltrim($request->decodedPath(), '/')]);

        foreach (self::UPDATE_PATHS as $pattern) {
            foreach ($spellings as $path) {
                if (fnmatch($pattern, $path)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @return list<array{0: string, 1: string, 2: string}>
     */
    private function findings(Request $request, bool $includeSerialized): array
    {
        $components = $request->input('components');

        if (!is_array($components)) {
            return [];
        }

        $found = [];
        $budget = self::MAX_NODES;

        foreach (array_slice($components, 0, self::MAX_COMPONENTS) as $component) {
            if (!is_array($component)) {
                continue;
            }

            if (is_array($component['updates'] ?? null)) {
                $this->walk($component['updates'], 0, $budget, function (mixed $node) use (&$found, $includeSerialized): void {
                    if ($this->isSyntheticTuple($node)) {
                        $found[self::LABEL_UPDATE_INJECTION] = true;
                    }
                    if ($includeSerialized && $this->isSerializedObject($node)) {
                        $found[self::LABEL_SERIALIZED] = true;
                    }
                });
            }

            if ($includeSerialized && is_array($component['calls'] ?? null)) {
                foreach ($component['calls'] as $call) {
                    if (is_array($call) && is_array($call['params'] ?? null)) {
                        $this->walk($call['params'], 0, $budget, function (mixed $node) use (&$found): void {
                            if ($this->isSerializedObject($node)) {
                                $found[self::LABEL_SERIALIZED] = true;
                            }
                        });
                    }
                }
            }

            $data = $this->snapshotData($component['snapshot'] ?? null);

            if ($data !== null) {
                $this->walk($data, 0, $budget, function (mixed $node) use (&$found, $includeSerialized): void {
                    if ($this->namesNonCollectionClass($node)) {
                        $found[self::LABEL_SNAPSHOT_CLASS] = true;
                    }
                    if ($includeSerialized && $this->isSerializedObject($node)) {
                        $found[self::LABEL_SERIALIZED] = true;
                    }
                });
            }
        }

        $out = [];

        foreach ([self::LABEL_UPDATE_INJECTION, self::LABEL_SNAPSHOT_CLASS, self::LABEL_SERIALIZED] as $label) {
            if (isset($found[$label])) {
                $out[] = [$label, 'high', 'livewire'];
            }
        }

        return $out;
    }

    /**
     * Visit every node, depth- and count-bounded; the budget is shared across
     * the whole request so many small components cannot add up to a large one.
     */
    private function walk(mixed $node, int $depth, int &$budget, callable $visit): void
    {
        if ($budget <= 0 || $depth > self::MAX_DEPTH) {
            return;
        }

        $budget--;
        $visit($node);

        if (is_array($node)) {
            foreach ($node as $child) {
                $this->walk($child, $depth + 1, $budget, $visit);

                if ($budget <= 0) {
                    return;
                }
            }
        }
    }

    /** The snapshot's `data`, if it is a JSON string small enough to decode. */
    private function snapshotData(mixed $snapshot): ?array
    {
        if (!is_string($snapshot) || strlen($snapshot) > self::MAX_SNAPSHOT_BYTES) {
            return null;
        }

        $decoded = json_decode($snapshot, true, 64);

        return is_array($decoded) && is_array($decoded['data'] ?? null) ? $decoded['data'] : null;
    }

    /**
     * Livewire's own test (BaseUtils::isSyntheticTuple): two elements, with
     * an `s` key under key 1 — narrowed to real synthesizers.
     *
     * Not a list check: Livewire destructures `[$value, $meta]` by key, so a
     * tuple sent as {"1": {...}, "0": ...} is hydrated all the same.
     */
    private function isSyntheticTuple(mixed $node): bool
    {
        return is_array($node)
            && count($node) === 2
            && is_array($node[1] ?? null)
            && is_string($node[1]['s'] ?? null)
            && in_array($node[1]['s'], self::SYNTH_KEYS, true);
    }

    private function namesNonCollectionClass(mixed $node): bool
    {
        return $this->isSyntheticTuple($node)
            && $node[1]['s'] === 'clctn'
            && is_string($node[1]['class'] ?? null)
            && preg_match('/Collection$/i', $node[1]['class']) !== 1;
    }

    private function isSerializedObject(mixed $node): bool
    {
        return is_string($node)
            && preg_match(ThreatDetectionService::PHP_OBJECT_PATTERN, substr($node, 0, self::MAX_STRING_BYTES)) === 1;
    }
}
