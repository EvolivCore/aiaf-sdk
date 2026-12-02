<?php
/**
 * Plugin settings: defaults and validation. Used by the admin form's sanitize callback and by every
 * request, so a setting that would weaken verification can never be stored in the first place.
 */

declare(strict_types=1);

namespace AIDR;

final class Settings
{
    public const OPTION = 'aidr_settings';

    public const DEFAULTS = [
        'issuer' => '',
        'public_origin' => '',
        'min_agal' => 0,
        'min_oal' => 0,
        'min_kal' => 0,
        'required_capabilities' => [],
        'bypass' => [],
        'blocked_aids' => [],
        'blocked_domains' => [],
        'max_upheld_abuse_reports' => null,
        'log_retention_days' => 30,
        // /.well-known/aiaf-relying-party (AIAF 6.5). Both off unless the owner switches them on.
        'publish_policy' => false,
        'policy_contact' => '',
        'list_in_directory' => false,
    ];

    /**
     * Normalise raw input (form fields or stored option). Lists may arrive as newline- or
     * comma-separated strings. Invalid values are dropped and reported in `$errors`.
     *
     * @param array<string, mixed> $raw
     * @param list<string> $errors
     * @return array<string, mixed>
     */
    public static function normalise(array $raw, array &$errors = []): array
    {
        $out = self::DEFAULTS;

        $issuer = rtrim(trim((string) ($raw['issuer'] ?? '')), '/');
        if ($issuer !== '' && preg_match('~^https://[^/\s?#]+$~', $issuer) !== 1) {
            $errors[] = 'The registry issuer must be an https:// origin, e.g. https://registry.example.';
            $issuer = '';
        }
        $out['issuer'] = $issuer;

        $origin = rtrim(trim((string) ($raw['public_origin'] ?? '')), '/');
        if ($origin !== '' && preg_match('~^https?://[^/\s?#]+$~', $origin) !== 1) {
            $errors[] = 'The public origin must look like https://www.example.com (no path).';
            $origin = '';
        }
        $out['public_origin'] = $origin;

        foreach (['min_agal', 'min_oal', 'min_kal'] as $floor) {
            $value = (int) ($raw[$floor] ?? 0);
            $out[$floor] = max(0, min(3, $value));
        }

        $out['required_capabilities'] = self::lines($raw['required_capabilities'] ?? [], '/^[a-z0-9._-]+$/i');
        $out['blocked_aids'] = self::lines($raw['blocked_aids'] ?? [], '/^aid:v1:[a-z0-9-]+:[0-9A-Z]{26}:[a-z0-9]{4}$/');
        $out['blocked_domains'] = array_map('strtolower', self::lines($raw['blocked_domains'] ?? [], '/^[a-z0-9.-]+\.[a-z0-9-]+$/i'));

        $bypass = [];
        foreach (self::lines($raw['bypass'] ?? []) as $rule) {
            if (Path::compile($rule) === null) {
                $errors[] = "Bypass rule is not a valid regular expression and was dropped: $rule";
                continue;
            }
            $bypass[] = $rule;
        }
        $out['bypass'] = $bypass;

        $limit = $raw['max_upheld_abuse_reports'] ?? null;
        $out['max_upheld_abuse_reports'] = ($limit === null || $limit === '') ? null : max(0, (int) $limit);
        $out['log_retention_days'] = max(1, min(365, (int) ($raw['log_retention_days'] ?? 30)));

        $out['publish_policy'] = self::flag($raw['publish_policy'] ?? false);
        $contact = trim((string) ($raw['policy_contact'] ?? ''));
        if ($contact !== '' && (preg_match('~^(mailto:|https://)\S+$~', $contact) !== 1 || strlen($contact) > 320)) {
            $errors[] = 'The policy contact must be a mailto: or https:// address; it was dropped.';
            $contact = '';
        }
        $out['policy_contact'] = $contact;
        $out['list_in_directory'] = self::flag($raw['list_in_directory'] ?? false);
        if ($out['list_in_directory'] && !$out['publish_policy']) {
            // Consent to be listed lives in the published document: without it there is nothing to read.
            $errors[] = 'Listing needs the policy document to be published; listing was switched off.';
            $out['list_in_directory'] = false;
        }
        return $out;
    }

    /** A checkbox or a stored boolean: only an explicit yes is on. */
    private static function flag(mixed $value): bool
    {
        return $value === true || $value === 1 || $value === '1' || $value === 'on';
    }

    /** @return list<string> */
    private static function lines(mixed $value, ?string $pattern = null): array
    {
        $items = is_array($value) ? $value : preg_split('/[\r\n,]+/', (string) $value);
        $clean = [];
        foreach ($items ?: [] as $item) {
            $item = trim((string) $item);
            if ($item !== '' && ($pattern === null || preg_match($pattern, $item) === 1)) {
                $clean[] = $item;
            }
        }
        return array_values(array_unique($clean));
    }
}
