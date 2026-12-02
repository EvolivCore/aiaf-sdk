<?php
/**
 * The site's own statement that it verifies AIAF agents: /.well-known/aiaf-relying-party
 * (AIAF §6.5). Optional, and off unless the site owner switches it on in the plugin's settings.
 *
 * It is built from the settings the plugin enforces, so the two cannot drift. Serving it calls
 * nobody. `directory_listing` (a second switch) is the owner's consent to be named in the
 * registry's public list of verifying sites; the registry reads this file only after someone asks
 * it to, and takes the site off its list once the consent is gone.
 */

declare(strict_types=1);

namespace AIDR;

final class PolicyDocument
{
    public const PATH = '/.well-known/aiaf-relying-party';
    public const VERSION = 1;

    /**
     * @param array<string, mixed> $settings normalised plugin settings
     * @return array<string, mixed>|null the document, or null when publishing is off or no registry is set
     */
    public static function build(array $settings): ?array
    {
        $issuer = (string) ($settings['issuer'] ?? '');
        if (empty($settings['publish_policy']) || $issuer === '') {
            return null;
        }
        $document = ['aiaf_relying_party' => self::VERSION, 'registries' => [$issuer]];
        $floors = [];
        foreach (['agal' => 'min_agal', 'oal' => 'min_oal', 'kal' => 'min_kal'] as $name => $key) {
            $level = (int) ($settings[$key] ?? 0);
            if ($level > 0) {
                $floors[$name] = $level;
            }
        }
        if ($floors !== []) {
            $document['minimum_assurance'] = $floors;
        }
        $contact = (string) ($settings['policy_contact'] ?? '');
        if ($contact !== '') {
            $document['contact'] = $contact;
        }
        if (!empty($settings['list_in_directory'])) {
            $document['directory_listing'] = [$issuer];
        }
        return $document;
    }

    /** True when this request is one the document answers: GET or HEAD on exactly its path. */
    public static function matches(string $method, string $rawPath): bool
    {
        return ($method === 'GET' || $method === 'HEAD') && $rawPath === self::PATH;
    }
}
