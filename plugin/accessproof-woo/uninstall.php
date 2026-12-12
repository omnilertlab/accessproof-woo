<?php
/**
 * AccessProof for WooCommerce uninstall cleanup.
 *
 * Removes plugin settings and license-validation state only. Merchant
 * content is deliberately kept: alt text you approved and any
 * accessibility statement page you generated belong to your store.
 *
 * @package AccessProof_Woo
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

delete_option( 'accessproof_woo_settings' );
delete_option( 'accessproof_woo_license' );
delete_transient( 'accessproof_woo_audit_lock' );

if ( is_multisite() ) {
	$accessproof_site_ids = get_sites( array( 'fields' => 'ids' ) );
	foreach ( $accessproof_site_ids as $accessproof_site_id ) {
		switch_to_blog( (int) $accessproof_site_id );
		delete_option( 'accessproof_woo_settings' );
		delete_option( 'accessproof_woo_license' );
		delete_transient( 'accessproof_woo_audit_lock' );
		restore_current_blog();
	}
}
