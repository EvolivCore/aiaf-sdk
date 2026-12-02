<?php
/**
 * /.well-known/aiaf-relying-party (AIAF 6.5): off unless the owner switches it on, built from the
 * settings the plugin enforces, and listing is a second, separate consent.
 */

declare(strict_types=1);

use AIDR\PolicyDocument;
use AIDR\Settings;

test('policy document: off by default, and off without a registry', static function () {
    same(null, PolicyDocument::build(Settings::normalise(['issuer' => 'https://registry.example'])));
    same(null, PolicyDocument::build(Settings::normalise(['publish_policy' => '1'])));
    same(false, Settings::DEFAULTS['publish_policy']);
    same(false, Settings::DEFAULTS['list_in_directory']);
});

test('policy document: states the registry and the floors the plugin enforces', static function () {
    $settings = Settings::normalise(['issuer' => 'https://registry.example/', 'publish_policy' => '1',
        'min_agal' => '1', 'min_oal' => '2', 'policy_contact' => 'mailto:security@shop.example']);
    same(['aiaf_relying_party' => 1, 'registries' => ['https://registry.example'],
        'minimum_assurance' => ['agal' => 1, 'oal' => 2], 'contact' => 'mailto:security@shop.example'],
        PolicyDocument::build($settings));
});

test('policy document: publishing is not consent to be listed; listing is a second switch', static function () {
    $published = PolicyDocument::build(Settings::normalise(['issuer' => 'https://registry.example', 'publish_policy' => 'on']));
    check(!array_key_exists('directory_listing', $published));
    check(!array_key_exists('contact', $published) && !array_key_exists('minimum_assurance', $published));
    $listed = PolicyDocument::build(Settings::normalise(['issuer' => 'https://registry.example',
        'publish_policy' => '1', 'list_in_directory' => '1']));
    same(['https://registry.example'], $listed['directory_listing']);
});

test('policy document: listing without publishing is switched off with a reason', static function () {
    $errors = [];
    $settings = Settings::normalise(['issuer' => 'https://registry.example', 'list_in_directory' => '1'], $errors);
    same(false, $settings['list_in_directory']);
    same(1, count($errors));
    same(null, PolicyDocument::build($settings));
});

test('policy document: a contact that is not mailto: or https: is dropped with a reason', static function () {
    foreach (['security@shop.example', 'javascript:alert(1)', 'mailto:a b@shop.example', 'http://shop.example/c'] as $bad) {
        $errors = [];
        $settings = Settings::normalise(['issuer' => 'https://registry.example', 'publish_policy' => '1',
            'policy_contact' => $bad], $errors);
        same('', $settings['policy_contact'], $bad);
        same(1, count($errors), $bad);
    }
});

test('policy document: only an explicit yes switches a checkbox on', static function () {
    foreach (['0', '', 'no', 'false', null, 0, []] as $off) {
        same(false, Settings::normalise(['publish_policy' => $off])['publish_policy']);
    }
    foreach (['1', 'on', true, 1] as $on) {
        same(true, Settings::normalise(['publish_policy' => $on])['publish_policy']);
    }
});

test('policy document: answers only GET and HEAD on the exact path', static function () {
    check(PolicyDocument::matches('GET', PolicyDocument::PATH));
    check(PolicyDocument::matches('HEAD', PolicyDocument::PATH));
    check(!PolicyDocument::matches('POST', PolicyDocument::PATH));
    check(!PolicyDocument::matches('GET', PolicyDocument::PATH . '/'));
    check(!PolicyDocument::matches('GET', '/blog' . PolicyDocument::PATH));
});
