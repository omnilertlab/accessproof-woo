<?php
/**
 * AccessProof for WooCommerce uninstall cleanup.
 *
 * Removes plugin settings, license-validation state and cached audit /
 * statement results only. Merchant content is deliberately kept: alt
 * text you approved, decorative markings and any accessibility
 * statement page you generated belong to your store.
 *
 * @package AccessProof_Woo
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'accessproof_woo_settings' );
delete_option( 'accessproof_woo_license' );
delete_transient( 'accessproof_woo_audit_cache' );
delete_transient( 'accessproof_woo_statement_cache' );
delete_transient( 'accessproof_woo_audit_lock' );
delete_transient( 'accessproof_woo_site_status' );

if ( is_multisite() ) {
	// number => 0: no 100-site default cap, so large networks clean up fully.
	$accessproof_woo_site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( $accessproof_woo_site_ids as $accessproof_woo_site_id ) {
		switch_to_blog( (int) $accessproof_woo_site_id );
		delete_option( 'accessproof_woo_settings' );
		delete_option( 'accessproof_woo_license' );
		delete_transient( 'accessproof_woo_audit_cache' );
		delete_transient( 'accessproof_woo_statement_cache' );
		delete_transient( 'accessproof_woo_audit_lock' );
		delete_transient( 'accessproof_woo_site_status' );
		restore_current_blog();
	}
}
