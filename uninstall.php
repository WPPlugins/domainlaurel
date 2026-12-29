<?php
/**
 * DomainLaurel uninstall cleanup.
 *
 * Removes plugin settings (including consent record) and cached scans.
 * Free Watch subscriptions live on the DomainLaurel service, not in
 * WordPress; they are stopped from the unsubscribe link in any Free
 * Watch email.
 *
 * @package DomainLaurel
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$domainlaurel_settings = get_option( 'domainlaurel_settings', array() );

// Delete the cached scan for the configured domain, if any.
if ( is_array( $domainlaurel_settings ) && ! empty( $domainlaurel_settings['domain'] ) ) {
	delete_transient( 'domainlaurel_scan_' . md5( $domainlaurel_settings['domain'] ) );
}

// Delete the cached scan for this site's own domain.
$domainlaurel_host = wp_parse_url( home_url(), PHP_URL_HOST );
if ( $domainlaurel_host ) {
	$domainlaurel_host = strtolower( $domainlaurel_host );
	if ( 0 === strpos( $domainlaurel_host, 'www.' ) ) {
		$domainlaurel_host = substr( $domainlaurel_host, 4 );
	}
	delete_transient( 'domainlaurel_scan_' . md5( $domainlaurel_host ) );
}

delete_option( 'domainlaurel_settings' );
