<?php
/**
 * Plugin Name:       DomainLaurel
 * Plugin URI:        https://domainlaurel.com
 * Description:       See your site's free A–F email-spoofing and domain-security grade (DMARC, SPF, DKIM, SSL, security headers) right in wp-admin, with free weekly monitoring alerts. No card required.
 * Version:           1.0.0
 * Author:            The R Thompson Group
 * Author URI:        https://therthompsongroupinc.com
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       domainlaurel
 * Domain Path:       /languages
 * Requires at least: 6.0
 * Requires PHP:      7.4
 *
 * @package DomainLaurel
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'DOMAINLAUREL_VERSION', '1.0.0' );
define( 'DOMAINLAUREL_API_BASE', 'https://domainlaurel.com/scan/api' );
define( 'DOMAINLAUREL_SERVICE_URL', 'https://domainlaurel.com' );
define( 'DOMAINLAUREL_OPTION', 'domainlaurel_settings' );
define( 'DOMAINLAUREL_CACHE_TTL', 12 * HOUR_IN_SECONDS );

/**
 * Default settings. Consent defaults to off: nothing is sent to the
 * DomainLaurel service until an administrator explicitly opts in.
 *
 * @return array{consent:int,consent_at:string,domain:string}
 */
function domainlaurel_default_settings() {
	return array(
		'consent'    => 0,
		'consent_at' => '',
		'domain'     => '',
	);
}

/**
 * Get plugin settings merged with defaults.
 *
 * @return array{consent:int,consent_at:string,domain:string}
 */
function domainlaurel_get_settings() {
	$saved = get_option( DOMAINLAUREL_OPTION, array() );
	if ( ! is_array( $saved ) ) {
		$saved = array();
	}
	return array_merge( domainlaurel_default_settings(), $saved );
}

/**
 * Sanitize a domain name the same way the DomainLaurel API expects it:
 * lowercase host only, no scheme, path, port, or leading www.
 *
 * @param string $raw Raw user input.
 * @return string Sanitized domain, or empty string if invalid.
 */
function domainlaurel_sanitize_domain( $raw ) {
	$domain = strtolower( trim( (string) $raw ) );
	$domain = preg_replace( '#^https?://#', '', $domain );
	$domain = explode( '/', $domain )[0];
	$domain = explode( ':', $domain )[0];
	$domain = rtrim( $domain, '.' );
	if ( 0 === strpos( $domain, 'www.' ) ) {
		$domain = substr( $domain, 4 );
	}
	if ( strlen( $domain ) > 253 || ! preg_match( '/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/', $domain ) ) {
		return '';
	}
	return sanitize_text_field( $domain );
}

/**
 * The domain to scan: administrator override if set, otherwise this
 * site's own host.
 *
 * @return string Domain, or empty string if it cannot be determined
 *                (for example a local development host with no dot).
 */
function domainlaurel_site_domain() {
	$settings = domainlaurel_get_settings();
	if ( ! empty( $settings['domain'] ) ) {
		return $settings['domain'];
	}
	$host = wp_parse_url( home_url(), PHP_URL_HOST );
	return $host ? domainlaurel_sanitize_domain( $host ) : '';
}

/**
 * Transient key for a domain's cached scan.
 *
 * @param string $domain Domain name.
 * @return string Transient key.
 */
function domainlaurel_cache_key( $domain ) {
	return 'domainlaurel_scan_' . md5( $domain );
}

/**
 * Fetch a scan for a domain from the DomainLaurel service.
 *
 * Only the domain name is sent. Results are cached for 12 hours, which
 * keeps the site well inside the service rate limit (20 requests per
 * hour per IP address). Errors are cached briefly (15 minutes) so a
 * broken domain cannot hammer the service on every admin page load.
 *
 * Callers must check consent before calling this function.
 *
 * @param string $domain Domain to scan.
 * @param bool   $force  Bypass the cache and fetch a fresh scan.
 * @return array|WP_Error Scan data (grade, score, checks, scanned_at)
 *                        or WP_Error with a human-readable message.
 */
function domainlaurel_fetch_scan( $domain, $force = false ) {
	$key = domainlaurel_cache_key( $domain );

	if ( ! $force ) {
		$cached = get_transient( $key );
		if ( is_array( $cached ) ) {
			if ( ! empty( $cached['error'] ) ) {
				return new WP_Error( 'domainlaurel_scan_error', $cached['error'] );
			}
			return $cached;
		}
	}

	$response = wp_remote_post(
		DOMAINLAUREL_API_BASE . '/scan',
		array(
			'timeout' => 30,
			'headers' => array(
				'Content-Type' => 'application/json',
				'User-Agent'   => 'DomainLaurel-WordPress/' . DOMAINLAUREL_VERSION,
			),
			'body'    => wp_json_encode( array( 'domain' => $domain ) ),
		)
	);

	if ( is_wp_error( $response ) ) {
		$message = __( 'Could not reach the DomainLaurel service. Check that this site can make outbound HTTPS requests, then try again.', 'domainlaurel' );
		set_transient( $key, array( 'error' => $message ), 15 * MINUTE_IN_SECONDS );
		return new WP_Error( 'domainlaurel_unreachable', $message );
	}

	$status = (int) wp_remote_retrieve_response_code( $response );
	$data   = json_decode( wp_remote_retrieve_body( $response ), true );

	if ( 200 !== $status || ! is_array( $data ) || empty( $data['grade'] ) ) {
		if ( 429 === $status ) {
			$message = __( 'The DomainLaurel service rate limit was reached for this server. Please try again in an hour.', 'domainlaurel' );
		} elseif ( is_array( $data ) && ! empty( $data['error'] ) && is_string( $data['error'] ) ) {
			$message = sanitize_text_field( $data['error'] );
		} else {
			$message = __( 'The DomainLaurel service returned an unexpected response. Please try again later.', 'domainlaurel' );
		}
		set_transient( $key, array( 'error' => $message ), 15 * MINUTE_IN_SECONDS );
		return new WP_Error( 'domainlaurel_scan_error', $message );
	}

	$grade = strtoupper( sanitize_text_field( $data['grade'] ) );
	if ( ! in_array( $grade, array( 'A', 'B', 'C', 'D', 'F' ), true ) ) {
		$message = __( 'The DomainLaurel service returned an unexpected response. Please try again later.', 'domainlaurel' );
		set_transient( $key, array( 'error' => $message ), 15 * MINUTE_IN_SECONDS );
		return new WP_Error( 'domainlaurel_scan_error', $message );
	}

	$checks = array();
	if ( ! empty( $data['checks'] ) && is_array( $data['checks'] ) ) {
		foreach ( $data['checks'] as $check ) {
			if ( ! is_array( $check ) ) {
				continue;
			}
			$check_status = isset( $check['status'] ) ? sanitize_key( $check['status'] ) : '';
			if ( ! in_array( $check_status, array( 'pass', 'warn', 'fail' ), true ) ) {
				$check_status = 'warn';
			}
			$checks[] = array(
				'id'         => isset( $check['id'] ) ? sanitize_key( $check['id'] ) : '',
				'status'     => $check_status,
				'title'      => isset( $check['title'] ) ? sanitize_text_field( $check['title'] ) : '',
				'detail'     => isset( $check['detail'] ) ? sanitize_text_field( $check['detail'] ) : '',
				'fix_teaser' => ! empty( $check['fixTeaser'] ),
			);
		}
	}

	$scan = array(
		'domain'     => $domain,
		'grade'      => $grade,
		'score'      => isset( $data['score'] ) ? max( 0, min( 100, (int) $data['score'] ) ) : 0,
		'checks'     => $checks,
		'scanned_at' => isset( $data['scannedAt'] ) ? sanitize_text_field( $data['scannedAt'] ) : '',
	);

	set_transient( $key, $scan, DOMAINLAUREL_CACHE_TTL );
	return $scan;
}

/**
 * Sign an email address up for Free Watch (free weekly monitoring).
 *
 * Sends the email address and domain to the DomainLaurel service. The
 * service emails a confirmation link (double opt-in); nothing is
 * watched until that link is clicked.
 *
 * Callers must check consent before calling this function.
 *
 * @param string $email  Email address for alerts.
 * @param string $domain Domain to watch.
 * @return string|WP_Error Success message from the service, or WP_Error.
 */
function domainlaurel_signup_free_watch( $email, $domain ) {
	$response = wp_remote_post(
		DOMAINLAUREL_API_BASE . '/watch',
		array(
			'timeout' => 30,
			'headers' => array(
				'Content-Type' => 'application/json',
				'User-Agent'   => 'DomainLaurel-WordPress/' . DOMAINLAUREL_VERSION,
			),
			'body'    => wp_json_encode(
				array(
					'email'  => $email,
					'domain' => $domain,
				)
			),
		)
	);

	if ( is_wp_error( $response ) ) {
		return new WP_Error(
			'domainlaurel_unreachable',
			__( 'Could not reach the DomainLaurel service. Check that this site can make outbound HTTPS requests, then try again.', 'domainlaurel' )
		);
	}

	$status = (int) wp_remote_retrieve_response_code( $response );
	$data   = json_decode( wp_remote_retrieve_body( $response ), true );

	if ( 200 === $status && is_array( $data ) && ! empty( $data['ok'] ) ) {
		if ( ! empty( $data['message'] ) && is_string( $data['message'] ) ) {
			return sanitize_text_field( $data['message'] );
		}
		return __( 'Check your email — tap the confirmation link and Free Watch starts.', 'domainlaurel' );
	}

	if ( 429 === $status ) {
		return new WP_Error(
			'domainlaurel_rate_limited',
			__( 'Too many Free Watch signups right now. Please try again in an hour.', 'domainlaurel' )
		);
	}

	if ( is_array( $data ) && ! empty( $data['error'] ) && is_string( $data['error'] ) ) {
		return new WP_Error( 'domainlaurel_watch_error', sanitize_text_field( $data['error'] ) );
	}

	return new WP_Error(
		'domainlaurel_watch_error',
		__( 'The DomainLaurel service returned an unexpected response. Please try again later.', 'domainlaurel' )
	);
}

/**
 * Record administrator consent to contact the DomainLaurel service.
 */
function domainlaurel_record_consent() {
	$settings               = domainlaurel_get_settings();
	$settings['consent']    = 1;
	$settings['consent_at'] = gmdate( 'c' );
	update_option( DOMAINLAUREL_OPTION, $settings );
}

/**
 * Whether an administrator has consented to external service calls.
 *
 * @return bool
 */
function domainlaurel_has_consent() {
	$settings = domainlaurel_get_settings();
	return ! empty( $settings['consent'] );
}

/**
 * Activation: store defaults with consent off. No API call is made.
 */
function domainlaurel_activate() {
	if ( false === get_option( DOMAINLAUREL_OPTION, false ) ) {
		add_option( DOMAINLAUREL_OPTION, domainlaurel_default_settings() );
	}
}
register_activation_hook( __FILE__, 'domainlaurel_activate' );

/**
 * Deactivation: drop cached scans. Settings are kept so consent and
 * the domain override survive a deactivate/reactivate cycle; they are
 * removed on uninstall.
 */
function domainlaurel_deactivate() {
	$domain = domainlaurel_site_domain();
	if ( $domain ) {
		delete_transient( domainlaurel_cache_key( $domain ) );
	}
}
register_deactivation_hook( __FILE__, 'domainlaurel_deactivate' );

/**
 * Register the settings option and its sanitizer.
 */
function domainlaurel_register_settings() {
	register_setting(
		'domainlaurel',
		DOMAINLAUREL_OPTION,
		array(
			'type'              => 'array',
			'sanitize_callback' => 'domainlaurel_sanitize_settings',
			'default'           => domainlaurel_default_settings(),
		)
	);
}
add_action( 'admin_init', 'domainlaurel_register_settings' );

/**
 * Sanitize settings submitted from the settings page.
 *
 * @param mixed $input Raw submitted values.
 * @return array Sanitized settings.
 */
function domainlaurel_sanitize_settings( $input ) {
	$settings = domainlaurel_get_settings();
	if ( ! is_array( $input ) ) {
		return $settings;
	}

	if ( isset( $input['domain'] ) ) {
		$raw_domain = sanitize_text_field( wp_unslash( $input['domain'] ) );
		if ( '' === trim( $raw_domain ) ) {
			$settings['domain'] = '';
		} else {
			$clean = domainlaurel_sanitize_domain( $raw_domain );
			if ( '' === $clean ) {
				add_settings_error(
					DOMAINLAUREL_OPTION,
					'domainlaurel_invalid_domain',
					__( 'That does not look like a valid domain. Enter something like yourbusiness.com, or leave it blank to use this site\'s domain.', 'domainlaurel' )
				);
			} else {
				if ( $clean !== $settings['domain'] ) {
					delete_transient( domainlaurel_cache_key( $clean ) );
				}
				$settings['domain'] = $clean;
			}
		}
	}

	// Consent can be withdrawn here. Granting consent happens through
	// the explicit consent form, not this settings save.
	if ( isset( $input['withdraw_consent'] ) && $input['withdraw_consent'] ) {
		$settings['consent']    = 0;
		$settings['consent_at'] = '';
		$domain                 = domainlaurel_site_domain();
		if ( $domain ) {
			delete_transient( domainlaurel_cache_key( $domain ) );
		}
	}

	return $settings;
}

/**
 * Add the settings page under Settings > DomainLaurel.
 */
function domainlaurel_add_settings_page() {
	add_options_page(
		__( 'DomainLaurel', 'domainlaurel' ),
		__( 'DomainLaurel', 'domainlaurel' ),
		'manage_options',
		'domainlaurel',
		'domainlaurel_render_settings_page'
	);
}
add_action( 'admin_menu', 'domainlaurel_add_settings_page' );

/**
 * Add a Settings link on the Plugins screen.
 *
 * @param string[] $links Existing action links.
 * @return string[] Links with Settings added.
 */
function domainlaurel_plugin_action_links( $links ) {
	$settings_link = '<a href="' . esc_url( admin_url( 'options-general.php?page=domainlaurel' ) ) . '">' . esc_html__( 'Settings', 'domainlaurel' ) . '</a>';
	array_unshift( $links, $settings_link );
	return $links;
}
add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), 'domainlaurel_plugin_action_links' );

/**
 * Enqueue admin styles only on the dashboard and our settings page.
 *
 * @param string $hook_suffix Current admin page hook.
 */
function domainlaurel_enqueue_admin_styles( $hook_suffix ) {
	if ( 'index.php' !== $hook_suffix && 'settings_page_domainlaurel' !== $hook_suffix ) {
		return;
	}
	wp_enqueue_style(
		'domainlaurel-admin',
		plugins_url( 'assets/admin.css', __FILE__ ),
		array(),
		DOMAINLAUREL_VERSION
	);
}
add_action( 'admin_enqueue_scripts', 'domainlaurel_enqueue_admin_styles' );

/**
 * Register the dashboard widget (administrators only).
 */
function domainlaurel_add_dashboard_widget() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	wp_add_dashboard_widget(
		'domainlaurel_dashboard_widget',
		__( 'DomainLaurel — Email & Domain Security Grade', 'domainlaurel' ),
		'domainlaurel_render_dashboard_widget'
	);
}
add_action( 'wp_dashboard_setup', 'domainlaurel_add_dashboard_widget' );

/**
 * External service disclosure text, shown before any data is sent.
 *
 * @return string Disclosure HTML (already escaped where needed).
 */
function domainlaurel_disclosure_html() {
	$html  = '<p>' . esc_html__( 'DomainLaurel is an external service operated by The R Thompson Group. To grade your domain it checks public records only — DMARC, SPF, DKIM, your SSL certificate, security headers, CAA and MX records. It never asks for your password and cannot change anything on your site.', 'domainlaurel' ) . '</p>';
	$html .= '<p>' . esc_html__( 'When you agree below, this plugin sends your domain name to the DomainLaurel service at domainlaurel.com to run the free scan. If you sign up for Free Watch, it also sends the email address you enter so the service can email you a confirmation link and weekly grade-drop alerts. Nothing is sent before you agree, and there is no tracking.', 'domainlaurel' ) . '</p>';
	$html .= '<p>' . sprintf(
		/* translators: %s: link to the DomainLaurel service page. */
		esc_html__( 'Service, terms and privacy information: %s', 'domainlaurel' ),
		'<a href="' . esc_url( DOMAINLAUREL_SERVICE_URL ) . '" target="_blank" rel="noopener noreferrer">domainlaurel.com</a>'
	) . '</p>';
	return $html;
}

/**
 * Render the consent form. Shown in the widget and on the settings
 * page until an administrator opts in. No API call happens before
 * this form is submitted.
 *
 * @param string $redirect_to Admin URL to return to after consent.
 */
function domainlaurel_render_consent_form( $redirect_to ) {
	$domain = domainlaurel_site_domain();
	echo '<div class="domainlaurel-consent">';
	echo '<p><strong>' . esc_html__( 'Can someone spoof your business email?', 'domainlaurel' ) . '</strong> ';
	echo esc_html__( 'Get this site\'s free A–F email-spoofing and domain-security grade, right here in wp-admin. Free scan, free weekly monitoring, no card required.', 'domainlaurel' ) . '</p>';
	// Disclosure HTML is built from escaped strings above.
	echo domainlaurel_disclosure_html(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
	echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
	echo '<input type="hidden" name="action" value="domainlaurel_consent" />';
	echo '<input type="hidden" name="redirect_to" value="' . esc_url( $redirect_to ) . '" />';
	wp_nonce_field( 'domainlaurel_consent' );
	echo '<p><label><input type="checkbox" name="domainlaurel_consent" value="1" required /> ';
	if ( $domain ) {
		echo sprintf(
			/* translators: %s: domain name that will be sent to the service. */
			esc_html__( 'I agree to send %s to the DomainLaurel service (domainlaurel.com) to run the free scan described above.', 'domainlaurel' ),
			'<strong>' . esc_html( $domain ) . '</strong>'
		);
	} else {
		esc_html_e( 'I agree to send my domain name to the DomainLaurel service (domainlaurel.com) to run the free scan described above.', 'domainlaurel' );
	}
	echo '</label></p>';
	submit_button( __( 'Agree and run my free scan', 'domainlaurel' ), 'primary', 'submit', false );
	echo '</form></div>';
}

/**
 * Handle the consent form submission.
 */
function domainlaurel_handle_consent() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to do this.', 'domainlaurel' ) );
	}
	check_admin_referer( 'domainlaurel_consent' );

	$redirect = isset( $_POST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_POST['redirect_to'] ) ) : admin_url( 'options-general.php?page=domainlaurel' );
	$redirect = wp_validate_redirect( $redirect, admin_url( 'options-general.php?page=domainlaurel' ) );

	if ( empty( $_POST['domainlaurel_consent'] ) ) {
		wp_safe_redirect( add_query_arg( 'domainlaurel_notice', 'consent_required', $redirect ) );
		exit;
	}

	domainlaurel_record_consent();
	wp_safe_redirect( add_query_arg( 'domainlaurel_notice', 'consent_saved', $redirect ) );
	exit;
}
add_action( 'admin_post_domainlaurel_consent', 'domainlaurel_handle_consent' );

/**
 * Handle the "Re-scan now" button (bypasses the 12-hour cache).
 */
function domainlaurel_handle_refresh() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to do this.', 'domainlaurel' ) );
	}
	check_admin_referer( 'domainlaurel_refresh' );

	$redirect = isset( $_POST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_POST['redirect_to'] ) ) : admin_url( 'options-general.php?page=domainlaurel' );
	$redirect = wp_validate_redirect( $redirect, admin_url( 'options-general.php?page=domainlaurel' ) );

	if ( ! domainlaurel_has_consent() ) {
		wp_safe_redirect( add_query_arg( 'domainlaurel_notice', 'consent_required', $redirect ) );
		exit;
	}

	$domain = domainlaurel_site_domain();
	if ( $domain ) {
		domainlaurel_fetch_scan( $domain, true );
	}
	wp_safe_redirect( add_query_arg( 'domainlaurel_notice', 'rescanned', $redirect ) );
	exit;
}
add_action( 'admin_post_domainlaurel_refresh', 'domainlaurel_handle_refresh' );

/**
 * Handle the Free Watch signup form.
 */
function domainlaurel_handle_watch_signup() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'You do not have permission to do this.', 'domainlaurel' ) );
	}
	check_admin_referer( 'domainlaurel_watch' );

	$redirect = admin_url( 'options-general.php?page=domainlaurel' );

	// Free Watch sends an email address and domain to the service, so
	// it needs the same explicit consent as the scan.
	if ( ! domainlaurel_has_consent() ) {
		if ( empty( $_POST['domainlaurel_consent'] ) ) {
			set_transient(
				'domainlaurel_watch_result_' . get_current_user_id(),
				array(
					'type'    => 'error',
					'message' => __( 'Please tick the consent box so we can send your email address and domain to the DomainLaurel service.', 'domainlaurel' ),
				),
				5 * MINUTE_IN_SECONDS
			);
			wp_safe_redirect( $redirect );
			exit;
		}
		domainlaurel_record_consent();
	}

	$email  = isset( $_POST['domainlaurel_watch_email'] ) ? sanitize_email( wp_unslash( $_POST['domainlaurel_watch_email'] ) ) : '';
	$domain = isset( $_POST['domainlaurel_watch_domain'] ) ? domainlaurel_sanitize_domain( sanitize_text_field( wp_unslash( $_POST['domainlaurel_watch_domain'] ) ) ) : '';

	if ( ! is_email( $email ) ) {
		$result = array(
			'type'    => 'error',
			'message' => __( 'Enter a valid email address for Free Watch alerts.', 'domainlaurel' ),
		);
	} elseif ( '' === $domain ) {
		$result = array(
			'type'    => 'error',
			'message' => __( 'Enter a valid domain, like yourbusiness.com.', 'domainlaurel' ),
		);
	} else {
		$signup = domainlaurel_signup_free_watch( $email, $domain );
		if ( is_wp_error( $signup ) ) {
			$result = array(
				'type'    => 'error',
				'message' => $signup->get_error_message(),
			);
		} else {
			$result = array(
				'type'    => 'success',
				'message' => $signup,
			);
		}
	}

	set_transient( 'domainlaurel_watch_result_' . get_current_user_id(), $result, 5 * MINUTE_IN_SECONDS );
	wp_safe_redirect( $redirect );
	exit;
}
add_action( 'admin_post_domainlaurel_watch', 'domainlaurel_handle_watch_signup' );

/**
 * CSS class for a grade letter.
 *
 * @param string $grade Grade letter A–F.
 * @return string CSS class name.
 */
function domainlaurel_grade_class( $grade ) {
	if ( 'A' === $grade || 'B' === $grade ) {
		return 'domainlaurel-grade-good';
	}
	if ( 'C' === $grade ) {
		return 'domainlaurel-grade-warn';
	}
	return 'domainlaurel-grade-bad';
}

/**
 * Render the grade summary block (shared by widget and settings page).
 *
 * @param array  $scan        Scan data from domainlaurel_fetch_scan().
 * @param string $redirect_to Admin URL for the re-scan button.
 * @param bool   $full        Show every check (settings page) or only
 *                            problems (dashboard widget).
 */
function domainlaurel_render_scan_summary( $scan, $redirect_to, $full ) {
	$full_scan_url = add_query_arg( 'domain', $scan['domain'], DOMAINLAUREL_SERVICE_URL );

	echo '<div class="domainlaurel-summary">';
	echo '<div class="domainlaurel-grade ' . esc_attr( domainlaurel_grade_class( $scan['grade'] ) ) . '" aria-label="' . esc_attr(
		sprintf(
			/* translators: 1: grade letter, 2: score out of 100. */
			__( 'Grade %1$s, %2$d out of 100', 'domainlaurel' ),
			$scan['grade'],
			$scan['score']
		)
	) . '">' . esc_html( $scan['grade'] ) . '</div>';
	echo '<div class="domainlaurel-summary-text">';
	echo '<p class="domainlaurel-score"><strong>' . esc_html(
		sprintf(
			/* translators: 1: domain name, 2: score out of 100. */
			__( '%1$s — %2$d/100', 'domainlaurel' ),
			$scan['domain'],
			$scan['score']
		)
	) . '</strong></p>';

	$scanned = $scan['scanned_at'] ? strtotime( $scan['scanned_at'] ) : false;
	if ( $scanned ) {
		echo '<p class="description">' . esc_html(
			sprintf(
				/* translators: %s: human-readable time difference, e.g. "3 hours". */
				__( 'Last checked %s ago from public records. Results are cached for 12 hours.', 'domainlaurel' ),
				human_time_diff( $scanned )
			)
		) . '</p>';
	}
	echo '</div></div>';

	$problems = array_filter(
		$scan['checks'],
		static function ( $check ) {
			return 'pass' !== $check['status'];
		}
	);

	if ( $full ) {
		$shown = $scan['checks'];
	} else {
		$shown = array_slice( $problems, 0, 4 );
	}

	if ( ! $problems ) {
		echo '<p>' . esc_html__( 'Every check passed. Keep it that way with free weekly monitoring below.', 'domainlaurel' ) . '</p>';
	}

	if ( $shown ) {
		echo '<ul class="domainlaurel-checks">';
		foreach ( $shown as $check ) {
			$icon = 'pass' === $check['status'] ? '✓' : ( 'warn' === $check['status'] ? '!' : '✗' );
			echo '<li class="domainlaurel-check domainlaurel-check-' . esc_attr( $check['status'] ) . '">';
			echo '<span class="domainlaurel-check-icon" aria-hidden="true">' . esc_html( $icon ) . '</span> ';
			echo '<strong>' . esc_html( $check['title'] ) . '</strong>';
			if ( $full && '' !== $check['detail'] ) {
				echo '<br /><span class="description">' . esc_html( $check['detail'] ) . '</span>';
			}
			echo '</li>';
		}
		echo '</ul>';
		if ( ! $full && count( $problems ) > count( $shown ) ) {
			echo '<p class="description">' . esc_html(
				sprintf(
					/* translators: %d: number of additional problems. */
					_n( 'Plus %d more problem — see the full report.', 'Plus %d more problems — see the full report.', count( $problems ) - count( $shown ), 'domainlaurel' ),
					count( $problems ) - count( $shown )
				)
			) . '</p>';
		}
	}

	$has_fix_teaser = false;
	foreach ( $problems as $problem ) {
		if ( ! empty( $problem['fix_teaser'] ) ) {
			$has_fix_teaser = true;
			break;
		}
	}
	if ( $has_fix_teaser ) {
		echo '<p class="description">' . esc_html__( 'Guided fix-it is included in paid plans: the exact copy-paste record for each finding, plain-English steps, and verification by re-scan.', 'domainlaurel' ) . '</p>';
	}

	echo '<p class="domainlaurel-actions">';
	echo '<a class="button button-primary" href="' . esc_url( $full_scan_url ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'See the full free scan', 'domainlaurel' ) . '</a> ';
	echo '<a class="button" href="' . esc_url( admin_url( 'options-general.php?page=domainlaurel' ) ) . '">' . esc_html__( 'Free weekly monitoring', 'domainlaurel' ) . '</a>';
	echo '</p>';

	echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="domainlaurel-rescan">';
	echo '<input type="hidden" name="action" value="domainlaurel_refresh" />';
	echo '<input type="hidden" name="redirect_to" value="' . esc_url( $redirect_to ) . '" />';
	wp_nonce_field( 'domainlaurel_refresh' );
	submit_button( __( 'Re-scan now', 'domainlaurel' ), 'secondary small', 'submit', false );
	echo '</form>';
}

/**
 * Render the dashboard widget.
 */
function domainlaurel_render_dashboard_widget() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	if ( ! domainlaurel_has_consent() ) {
		domainlaurel_render_consent_form( admin_url( 'index.php' ) );
		return;
	}

	$domain = domainlaurel_site_domain();
	if ( '' === $domain ) {
		echo '<p>' . esc_html__( 'DomainLaurel could not work out this site\'s public domain (local or staging hosts cannot be scanned). Set the domain to scan on the settings page.', 'domainlaurel' ) . '</p>';
		echo '<p><a class="button" href="' . esc_url( admin_url( 'options-general.php?page=domainlaurel' ) ) . '">' . esc_html__( 'DomainLaurel settings', 'domainlaurel' ) . '</a></p>';
		return;
	}

	$scan = domainlaurel_fetch_scan( $domain );
	if ( is_wp_error( $scan ) ) {
		echo '<p>' . esc_html( $scan->get_error_message() ) . '</p>';
		echo '<p><a class="button" href="' . esc_url( add_query_arg( 'domain', $domain, DOMAINLAUREL_SERVICE_URL ) ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Run the free scan on domainlaurel.com', 'domainlaurel' ) . '</a></p>';
		return;
	}

	domainlaurel_render_scan_summary( $scan, admin_url( 'index.php' ), false );
}

/**
 * Render the Free Watch signup form (settings page).
 */
function domainlaurel_render_watch_form() {
	$domain     = domainlaurel_site_domain();
	$admin_user = wp_get_current_user();
	$email      = $admin_user ? $admin_user->user_email : '';

	echo '<h2>' . esc_html__( 'Free Watch — free weekly monitoring', 'domainlaurel' ) . '</h2>';
	echo '<p>' . esc_html__( 'Free Watch re-scans one domain every week and emails you only if the grade drops or a new problem appears, with 30 days of grade history. Free forever, no card, no password. You will get a confirmation email first — nothing is watched until you click it.', 'domainlaurel' ) . '</p>';

	echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
	echo '<input type="hidden" name="action" value="domainlaurel_watch" />';
	wp_nonce_field( 'domainlaurel_watch' );
	echo '<table class="form-table" role="presentation"><tbody>';
	echo '<tr><th scope="row"><label for="domainlaurel-watch-email">' . esc_html__( 'Email for alerts', 'domainlaurel' ) . '</label></th>';
	echo '<td><input type="email" class="regular-text" id="domainlaurel-watch-email" name="domainlaurel_watch_email" value="' . esc_attr( $email ) . '" required /></td></tr>';
	echo '<tr><th scope="row"><label for="domainlaurel-watch-domain">' . esc_html__( 'Domain to watch', 'domainlaurel' ) . '</label></th>';
	echo '<td><input type="text" class="regular-text" id="domainlaurel-watch-domain" name="domainlaurel_watch_domain" value="' . esc_attr( $domain ) . '" placeholder="yourbusiness.com" required /></td></tr>';
	echo '</tbody></table>';

	if ( ! domainlaurel_has_consent() ) {
		// Disclosure HTML is built from escaped strings.
		echo domainlaurel_disclosure_html(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		echo '<p><label><input type="checkbox" name="domainlaurel_consent" value="1" required /> ';
		esc_html_e( 'I agree to send my email address and domain to the DomainLaurel service (domainlaurel.com) for Free Watch, as described above.', 'domainlaurel' );
		echo '</label></p>';
	} else {
		echo '<p class="description">' . esc_html__( 'Submitting sends this email address and domain to the DomainLaurel service (domainlaurel.com), which emails a confirmation link. Unsubscribe any time from any alert email.', 'domainlaurel' ) . '</p>';
	}

	submit_button( __( 'Start Free Watch — free', 'domainlaurel' ) );
	echo '</form>';
}

/**
 * Render admin notices passed back via query string / transient.
 */
function domainlaurel_render_notices() {
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only notice flag set by our own redirects.
	$notice = isset( $_GET['domainlaurel_notice'] ) ? sanitize_key( wp_unslash( $_GET['domainlaurel_notice'] ) ) : '';
	$messages = array(
		'consent_saved'    => array( 'success', __( 'Thanks — DomainLaurel will now show your free grade. Nothing else is sent.', 'domainlaurel' ) ),
		'consent_required' => array( 'warning', __( 'Please tick the consent box first — nothing is sent to DomainLaurel without it.', 'domainlaurel' ) ),
		'rescanned'        => array( 'success', __( 'Re-scan complete.', 'domainlaurel' ) ),
	);
	if ( isset( $messages[ $notice ] ) ) {
		echo '<div class="notice notice-' . esc_attr( $messages[ $notice ][0] ) . ' is-dismissible"><p>' . esc_html( $messages[ $notice ][1] ) . '</p></div>';
	}

	$watch_result = get_transient( 'domainlaurel_watch_result_' . get_current_user_id() );
	if ( is_array( $watch_result ) && ! empty( $watch_result['message'] ) ) {
		delete_transient( 'domainlaurel_watch_result_' . get_current_user_id() );
		$class = 'success' === $watch_result['type'] ? 'notice-success' : 'notice-error';
		echo '<div class="notice ' . esc_attr( $class ) . ' is-dismissible"><p>' . esc_html( $watch_result['message'] ) . '</p></div>';
	}
}

/**
 * Render the settings page: grade, Free Watch, domain override,
 * consent status, and one section about paid plans.
 */
function domainlaurel_render_settings_page() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	$settings = domainlaurel_get_settings();
	$domain   = domainlaurel_site_domain();

	echo '<div class="wrap domainlaurel-settings">';
	echo '<h1>' . esc_html__( 'DomainLaurel — Free Email & Domain Security Grade', 'domainlaurel' ) . '</h1>';
	domainlaurel_render_notices();

	echo '<p>' . esc_html__( 'Can someone send email that looks like it came from your business — fake invoices, password resets, anything? DomainLaurel grades the public records that stop that (DMARC, SPF, DKIM), plus your SSL certificate and security headers. The scan and weekly monitoring are free. No card required.', 'domainlaurel' ) . '</p>';

	if ( ! domainlaurel_has_consent() ) {
		domainlaurel_render_consent_form( admin_url( 'options-general.php?page=domainlaurel' ) );
	} elseif ( '' === $domain ) {
		echo '<div class="notice notice-warning"><p>' . esc_html__( 'DomainLaurel could not work out this site\'s public domain (local or staging hosts cannot be scanned). Enter the domain to scan below.', 'domainlaurel' ) . '</p></div>';
	} else {
		$scan = domainlaurel_fetch_scan( $domain );
		if ( is_wp_error( $scan ) ) {
			echo '<div class="notice notice-error"><p>' . esc_html( $scan->get_error_message() ) . '</p></div>';
		} else {
			domainlaurel_render_scan_summary( $scan, admin_url( 'options-general.php?page=domainlaurel' ), true );
		}
	}

	echo '<hr />';
	domainlaurel_render_watch_form();

	echo '<hr />';
	echo '<h2>' . esc_html__( 'Settings', 'domainlaurel' ) . '</h2>';
	echo '<form method="post" action="options.php">';
	settings_fields( 'domainlaurel' );
	echo '<table class="form-table" role="presentation"><tbody>';
	echo '<tr><th scope="row"><label for="domainlaurel-domain">' . esc_html__( 'Domain to scan', 'domainlaurel' ) . '</label></th>';
	echo '<td><input type="text" class="regular-text" id="domainlaurel-domain" name="' . esc_attr( DOMAINLAUREL_OPTION ) . '[domain]" value="' . esc_attr( $settings['domain'] ) . '" placeholder="' . esc_attr( $domain ) . '" />';
	echo '<p class="description">' . esc_html__( 'Leave blank to scan this site\'s own domain. Set this if your email domain differs from your website domain.', 'domainlaurel' ) . '</p></td></tr>';

	if ( domainlaurel_has_consent() ) {
		echo '<tr><th scope="row">' . esc_html__( 'External service consent', 'domainlaurel' ) . '</th>';
		echo '<td><p>' . esc_html__( 'You agreed to send your domain name (and, for Free Watch, your email address) to the DomainLaurel service at domainlaurel.com.', 'domainlaurel' ) . '</p>';
		echo '<label><input type="checkbox" name="' . esc_attr( DOMAINLAUREL_OPTION ) . '[withdraw_consent]" value="1" /> ';
		esc_html_e( 'Withdraw consent and stop all calls to the DomainLaurel service', 'domainlaurel' );
		echo '</label></td></tr>';
	}
	echo '</tbody></table>';
	submit_button( __( 'Save settings', 'domainlaurel' ) );
	echo '</form>';

	echo '<hr />';
	echo '<h2>' . esc_html__( 'Want the exact fixes, done guided?', 'domainlaurel' ) . '</h2>';
	echo '<p>' . esc_html__( 'The free scan shows what is wrong. Paid DomainLaurel plans ($29/$59/$99 per month) add daily checks, more domains, and guided fix-it: the exact copy-paste DNS record for every finding, plain-English steps, and verification by re-scan. The Business plan adds dated Compliance Evidence Reports — evidence of your external controls for insurer or auditor questions (evidence only, never a certification or audit).', 'domainlaurel' ) . '</p>';
	echo '<p><a class="button button-primary" href="' . esc_url( DOMAINLAUREL_SERVICE_URL ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'See plans at domainlaurel.com', 'domainlaurel' ) . '</a></p>';
	echo '<p class="description">' . esc_html__( 'DomainLaurel by The R Thompson Group. Public records only — we never ask for your password and never log into your systems.', 'domainlaurel' ) . '</p>';

	echo '</div>';
}
