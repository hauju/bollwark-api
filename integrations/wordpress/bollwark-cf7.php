<?php
/**
 * Plugin Name: Bollwark for Contact Form 7
 * Description: Verify one configured contact form with Bollwark.
 * Version: 0.1.0
 * License: MIT
 */

defined('ABSPATH') || exit;

function bollwark_cf7_enabled($form) {
    return $form && defined('BOLLWARK_FORM_ID') && (int) $form->id() === (int) BOLLWARK_FORM_ID;
}

add_filter('wpcf7_form_elements', function ($html) {
    if (!bollwark_cf7_enabled(WPCF7_ContactForm::get_current()) || !defined('BOLLWARK_SITE_KEY')) {
        return $html;
    }
    wp_enqueue_script('bollwark-cf7', plugins_url('widget.js', __FILE__), array(), '0.1.0', true);
    $widget = sprintf('<div data-bollwark-sitekey="%s"></div>', esc_attr(BOLLWARK_SITE_KEY));
    return $html . $widget;
});

add_filter('wpcf7_spam', function ($spam, $submission) {
    if ($spam || !bollwark_cf7_enabled($submission->get_contact_form())) {
        return $spam;
    }
    $token = $_POST['captcha-token'] ?? null;
    if (!is_string($token) || trim($token) === '' || !defined('BOLLWARK_SECRET_KEY') || !BOLLWARK_SECRET_KEY) {
        return true;
    }
    $response = wp_remote_post('https://api.bollwark.eu/v1/verify', array(
        'timeout' => 5,
        'redirection' => 0,
        'headers' => array(
            'Authorization' => 'Bearer ' . BOLLWARK_SECRET_KEY,
            'Content-Type' => 'application/json',
        ),
        'body' => wp_json_encode(array('token' => wp_unslash($token))),
    ));
    if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
        return true;
    }
    $result = json_decode(wp_remote_retrieve_body($response), true);
    return ($result['success'] ?? false) !== true;
}, 10, 2);
