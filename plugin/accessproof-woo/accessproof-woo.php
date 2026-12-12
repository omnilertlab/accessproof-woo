<?php
/**
 * Plugin Name:       AccessProof for WooCommerce
 * Plugin URI:        https://accessproof.omnilert.tech
 * Description:       Audit your WooCommerce catalog for accessibility gaps — missing, filename-only, duplicated and title-repeated image alt text — check for an accessibility statement, generate an honest draft statement from real findings, and approve alt-text drafts before anything is written.
 * Version:           1.0.0
 * Author:            Mehraban Hamavandy (trading as OmniLertLab)
 * Author URI:        https://omnilert.tech
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       accessproof-woo
 * Domain Path:       /languages
 * Requires at least: 6.5
 * Requires PHP:      7.4
 * Requires Plugins:  woocommerce
 * WC requires at least: 7.0
 *
 * AccessProof reports what it detects in your catalog data and page
 * content. It never certifies compliance. Continuous technical baseline
 * monitoring. Not legal advice or a legal audit.
 *
 * @package AccessProof_Woo
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'ACCESSPROOF_WOO_VERSION', '1.0.0' );
define( 'ACCESSPROOF_WOO_FILE', __FILE__ );
define( 'ACCESSPROOF_WOO_DIR', plugin_dir_path( __FILE__ ) );
define( 'ACCESSPROOF_WOO_URL', plugin_dir_url( __FILE__ ) );
define( 'ACCESSPROOF_WOO_OPTION', 'accessproof_woo_settings' );
define( 'ACCESSPROOF_WOO_LICENSE_OPTION', 'accessproof_woo_license' );
define( 'ACCESSPROOF_WOO_VALIDATE_URL', 'https://accessproof.omnilert.tech/api/license/validate' );
define( 'ACCESSPROOF_WOO_REGISTER_URL', 'https://accessproof.omnilert.tech/api/site/register' );
define( 'ACCESSPROOF_WOO_AUDIT_TRANSIENT', 'accessproof_woo_audit_cache' );
define( 'ACCESSPROOF_WOO_STATEMENT_TRANSIENT', 'accessproof_woo_statement_cache' );
define( 'ACCESSPROOF_WOO_HOME_URL', 'https://accessproof.omnilert.tech' );

/**
 * Main plugin class. All checks run locally against WordPress and
 * WooCommerce APIs. The only outbound requests this plugin ever makes
 * are license validation and (after a valid license) site registration,
 * and only when an administrator enters a key or presses "Validate now"
 * for the optional paid founding-pilot monitoring service.
 */
final class AccessProof_Woo {

	/** @var array|null Per-request audit cache. */
	private static $audit_cache = null;

	/** @var array|null Per-request statement-check cache. */
	private static $statement_cache = null;

	/** @var array Per-request product-context cache (avoids N+1 lookups). */
	private static $context_cache = array();

	public static function init() {
		load_plugin_textdomain( 'accessproof-woo', false, dirname( plugin_basename( ACCESSPROOF_WOO_FILE ) ) . '/languages' );
		add_action( 'admin_menu', array( __CLASS__, 'register_menus' ) );
		add_action( 'admin_post_accessproof_refresh_audit', array( __CLASS__, 'handle_refresh_audit' ) );
		// Invalidate cached audit/statement results when relevant data changes.
		add_action( 'save_post', array( __CLASS__, 'maybe_invalidate_caches' ), 10, 2 );
		add_action( 'trashed_post', array( __CLASS__, 'invalidate_caches' ) );
		add_action( 'untrashed_post', array( __CLASS__, 'invalidate_caches' ) );
		add_action( 'deleted_post', array( __CLASS__, 'invalidate_caches' ) );
		add_action( 'added_post_meta', array( __CLASS__, 'maybe_invalidate_on_meta' ), 10, 3 );
		add_action( 'updated_post_meta', array( __CLASS__, 'maybe_invalidate_on_meta' ), 10, 3 );
		add_action( 'deleted_post_meta', array( __CLASS__, 'maybe_invalidate_on_meta' ), 10, 3 );
		add_action( 'wp_update_nav_menu', array( __CLASS__, 'invalidate_caches' ) );
		add_action( 'update_option', array( __CLASS__, 'maybe_invalidate_on_option' ), 10, 1 );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue_assets' ) );
		add_action( 'admin_post_accessproof_approve_alts', array( __CLASS__, 'handle_approve_alts' ) );
		add_action( 'admin_post_accessproof_save_settings', array( __CLASS__, 'handle_save_settings' ) );
		add_action( 'admin_post_accessproof_validate_license', array( __CLASS__, 'handle_validate_license' ) );
		add_action( 'admin_post_accessproof_create_statement', array( __CLASS__, 'handle_create_statement' ) );
		add_filter(
			'plugin_action_links_' . plugin_basename( ACCESSPROOF_WOO_FILE ),
			array( __CLASS__, 'action_links' )
		);
	}

	public static function activate() {
		if ( false === get_option( ACCESSPROOF_WOO_OPTION, false ) ) {
			add_option(
				ACCESSPROOF_WOO_OPTION,
				array(
					'license_key'    => '',
					'contact_email'  => '',
					'include_drafts' => 0,
					'installed_at'   => time(),
					'version'        => ACCESSPROOF_WOO_VERSION,
				),
				'',
				false
			);
		}
	}

	public static function deactivate() {
		self::invalidate_caches();
	}

	/** Drop cached audit + statement results (transient and per-request). */
	public static function invalidate_caches() {
		delete_transient( ACCESSPROOF_WOO_AUDIT_TRANSIENT );
		delete_transient( ACCESSPROOF_WOO_STATEMENT_TRANSIENT );
		delete_transient( 'accessproof_woo_audit_lock' );
		self::$audit_cache     = null;
		self::$statement_cache = null;
		self::$context_cache   = array();
	}

	public static function maybe_invalidate_caches( $post_id, $post = null ) {
		$type = $post && isset( $post->post_type ) ? $post->post_type : get_post_type( $post_id );
		if ( in_array( $type, array( 'product', 'product_variation', 'attachment', 'page', 'wp_template_part' ), true ) ) {
			self::invalidate_caches();
		}
	}

	public static function maybe_invalidate_on_option( $option ) {
		if ( in_array( $option, array( 'widget_block', 'widget_text', 'widget_custom_html', 'nav_menu_locations' ), true ) ) {
			self::invalidate_caches();
		}
	}

	public static function maybe_invalidate_on_meta( $meta_id, $object_id, $meta_key ) {
		if ( in_array( $meta_key, array( '_wp_attachment_image_alt', '_accessproof_decorative', '_product_image_gallery', '_thumbnail_id', '_product_attributes' ), true ) ) {
			self::invalidate_caches();
		}
	}

	/* -----------------------------------------------------------------
	 * Helpers
	 * ----------------------------------------------------------------- */

	/**
	 * Capability required to view plugin screens / run the audit.
	 * Shop managers (manage_woocommerce) can read and audit while
	 * WooCommerce is active; otherwise site administrators
	 * (manage_options). Writes additionally require object-level caps:
	 * edit_post on each attachment for alt writes, edit_pages for the
	 * statement draft, and manage_options for license changes.
	 */
	public static function capability() {
		return class_exists( 'WooCommerce' ) ? 'manage_woocommerce' : 'manage_options';
	}

	private static function require_capability() {
		if ( ! current_user_can( self::capability() ) ) {
			wp_die( esc_html__( 'You do not have permission to do this.', 'accessproof-woo' ) );
		}
	}

	private static function require_manage_options() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Only a site administrator can change the AccessProof license key.', 'accessproof-woo' ) );
		}
	}

	public static function settings() {
		$defaults = array(
			'license_key'    => '',
			'contact_email'  => '',
			'include_drafts' => 0,
		);
		$saved    = get_option( ACCESSPROOF_WOO_OPTION, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		return array_merge( $defaults, $saved );
	}

	private static function save_settings( $settings ) {
		update_option( ACCESSPROOF_WOO_OPTION, $settings, false );
	}

	private static function woo_active() {
		return class_exists( 'WooCommerce' ) && function_exists( 'wc_get_product' );
	}

	private static function normalize( $text ) {
		$text = html_entity_decode( wp_strip_all_tags( (string) $text ), ENT_QUOTES, 'UTF-8' );
		$text = function_exists( 'mb_strtolower' ) ? mb_strtolower( $text, 'UTF-8' ) : strtolower( $text );
		$text = preg_replace( '/[^\p{L}\p{N}]+/u', ' ', $text );
		return trim( preg_replace( '/\s+/u', ' ', (string) $text ) );
	}

	private static function redirect_with_notice( $page, $notice, $extra = array() ) {
		$args = array_merge(
			array(
				'page'       => $page,
				'apw_notice' => $notice,
			),
			$extra
		);
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) );
		exit;
	}

	public static function action_links( $links ) {
		$url     = admin_url( 'admin.php?page=accessproof-woo' );
		$links[] = '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Run audit', 'accessproof-woo' ) . '</a>';
		return $links;
	}

	public static function enqueue_assets( $hook_suffix ) {
		if ( false === strpos( (string) $hook_suffix, 'accessproof-woo' ) ) {
			return;
		}
		wp_enqueue_style(
			'accessproof-woo-admin',
			ACCESSPROOF_WOO_URL . 'assets/admin.css',
			array(),
			ACCESSPROOF_WOO_VERSION
		);
		wp_enqueue_script(
			'accessproof-woo-admin',
			ACCESSPROOF_WOO_URL . 'assets/admin.js',
			array(),
			ACCESSPROOF_WOO_VERSION,
			true
		);
		wp_localize_script(
			'accessproof-woo-admin',
			'accessproofWooI18n',
			array(
				'selectOne' => __( 'Tick at least one image to approve its draft alt text or mark it decorative.', 'accessproof-woo' ),
				/* translators: %d: number of selected images. */
				'confirm'   => __( 'Write the approved alt text (or decorative marking) for %d image(s)? Existing alt text on those images will be replaced.', 'accessproof-woo' ),
			)
		);
	}

	/* -----------------------------------------------------------------
	 * Catalog audit
	 * ----------------------------------------------------------------- */

	/**
	 * Audit product and variation images.
	 *
	 * Coverage: published products (plus drafts if enabled in settings),
	 * their featured and gallery images, and published variation images.
	 * Counts are per unique attachment unless labelled "image uses".
	 * Capped at 5,000 products / 5,000 variations scanned per run (the
	 * variation cap counts every variation examined, with or without an
	 * image) so a huge catalog cannot time out wp-admin; truncation is
	 * reported honestly. Results are transient-cached for 6 hours and
	 * invalidated on product/variation/attachment changes, or manually
	 * via the "Refresh audit" button.
	 *
	 * @return array {
	 *     counts, rows (prioritized issue rows), scanned_products,
	 *     scanned_variations, truncated, statuses
	 * }
	 */
	public static function audit_catalog( $force_refresh = false ) {
		if ( ! $force_refresh && null !== self::$audit_cache ) {
			return self::$audit_cache;
		}

		$settings = self::settings();
		$statuses = ! empty( $settings['include_drafts'] )
			? array( 'publish', 'draft', 'private' )
			: array( 'publish' );

		if ( ! $force_refresh ) {
			$cached = get_transient( ACCESSPROOF_WOO_AUDIT_TRANSIENT );
			if ( is_array( $cached ) && isset( $cached['counts'], $cached['rows'], $cached['statuses'] )
				&& $cached['statuses'] === $statuses
				&& isset( $cached['plugin_version'] ) && ACCESSPROOF_WOO_VERSION === $cached['plugin_version'] ) {
				$cached['from_cache']   = true;
				self::$audit_cache      = $cached;
				return self::$audit_cache;
			}
		}

		$images    = array(); // attachment_id => row data.
		$usages    = 0;
		$broken    = 0;
		$truncated = false;

		$add_usage = static function ( $attachment_id, $context ) use ( &$images, &$usages, &$broken ) {
			$attachment_id = (int) $attachment_id;
			if ( $attachment_id <= 0 ) {
				return;
			}
			if ( 'attachment' !== get_post_type( $attachment_id ) ) {
				$broken++;
				return;
			}
			$usages++;
			if ( ! isset( $images[ $attachment_id ] ) ) {
				$images[ $attachment_id ] = array(
					'attachment_id' => $attachment_id,
					'alt'           => (string) get_post_meta( $attachment_id, '_wp_attachment_image_alt', true ),
					'decorative'    => (bool) get_post_meta( $attachment_id, '_accessproof_decorative', true ),
					'contexts'      => array(),
					'context_count' => 0,
					'product_ids'   => array(),
					'issues'        => array(),
					'priority'      => 0,
					'suggestion'    => '',
				);
			}
			$images[ $attachment_id ]['context_count']++;
			if ( ! empty( $context['product_id'] ) ) {
				$images[ $attachment_id ]['product_ids'][ (int) $context['product_id'] ] = true;
			}
			// Cap stored contexts so a widely shared image cannot bloat
			// memory/the transient; context_count/product_ids stay exact.
			if ( count( $images[ $attachment_id ]['contexts'] ) < 10 ) {
				$images[ $attachment_id ]['contexts'][] = $context;
			}
		};

		// Products, in batches.
		$scanned_products = 0;
		$paged            = 1;
		do {
			$query = new WP_Query(
				array(
					'post_type'              => 'product',
					'post_status'            => $statuses,
					'posts_per_page'         => 200,
					'paged'                  => $paged,
					'fields'                 => 'ids',
					'orderby'                => 'ID',
					'order'                  => 'ASC',
					'update_post_term_cache' => false,
				)
			);
			$batch_ids = array_map( 'intval', $query->posts );
			if ( ! empty( $batch_ids ) ) {
				// Prime post/meta/term caches for the whole batch (no N+1).
				_prime_post_caches( $batch_ids, true, true );
				$attachment_ids = array();
				foreach ( $batch_ids as $pid ) {
					$thumb = (int) get_post_thumbnail_id( $pid );
					if ( $thumb > 0 ) {
						$attachment_ids[] = $thumb;
					}
					$gal = array_filter( array_map( 'intval', explode( ',', (string) get_post_meta( $pid, '_product_image_gallery', true ) ) ) );
					$attachment_ids = array_merge( $attachment_ids, $gal );
				}
				if ( ! empty( $attachment_ids ) ) {
					_prime_post_caches( array_values( array_unique( $attachment_ids ) ), false, true );
				}
			}
			foreach ( $query->posts as $product_id ) {
				if ( $scanned_products >= 5000 ) {
					$truncated = true;
					break 2;
				}
				$scanned_products++;
				$context_base = self::product_context( (int) $product_id );

				$featured = (int) get_post_thumbnail_id( $product_id );
				if ( $featured > 0 ) {
					$ctx                = $context_base;
					$ctx['role']        = __( 'Featured image', 'accessproof-woo' );
					$ctx['position']    = 0;
					$ctx['view_number'] = 1;
					$add_usage( $featured, $ctx );
				}

				$gallery = get_post_meta( $product_id, '_product_image_gallery', true );
				$gallery = array_filter( array_map( 'intval', explode( ',', (string) $gallery ) ) );
				$pos     = 1;
				foreach ( $gallery as $attachment_id ) {
					$ctx                = $context_base;
					$ctx['role']        = __( 'Gallery image', 'accessproof-woo' );
					$ctx['position']    = $pos;
					// View 1 is the featured image when one exists.
					$ctx['view_number'] = $featured > 0 ? $pos + 1 : $pos;
					$add_usage( $attachment_id, $ctx );
					$pos++;
				}
			}
			$paged++;
		} while ( $paged <= (int) $query->max_num_pages );

		// Variations. The cap counts every variation scanned, including
		// imageless ones, so a huge imageless catalog cannot scan unbounded.
		$scanned_variations      = 0;
		$variations_with_images  = 0;
		$paged              = 1;
		do {
			$query = new WP_Query(
				array(
					'post_type'              => 'product_variation',
					'post_status'            => $statuses,
					'posts_per_page'         => 200,
					'paged'                  => $paged,
					'fields'                 => 'ids',
					'orderby'                => 'ID',
					'order'                  => 'ASC',
					'update_post_term_cache' => false,
				)
			);
			$batch_ids = array_map( 'intval', $query->posts );
			if ( ! empty( $batch_ids ) ) {
				_prime_post_caches( $batch_ids, false, true );
				$related_ids = array();
				foreach ( $batch_ids as $vid ) {
					$thumb = (int) get_post_thumbnail_id( $vid );
					if ( $thumb > 0 ) {
						$related_ids[] = $thumb;
					}
					$parent = (int) wp_get_post_parent_id( $vid );
					if ( $parent > 0 ) {
						$related_ids[] = $parent;
					}
				}
				if ( ! empty( $related_ids ) ) {
					_prime_post_caches( array_values( array_unique( $related_ids ) ), true, true );
				}
			}
			foreach ( $query->posts as $variation_id ) {
				if ( $scanned_variations >= 5000 ) {
					$truncated = true;
					break 2;
				}
				$scanned_variations++;
				$attachment_id = (int) get_post_thumbnail_id( $variation_id );
				if ( $attachment_id <= 0 ) {
					continue;
				}
				$variations_with_images++;
				$parent_id = (int) wp_get_post_parent_id( $variation_id );
				$ctx       = self::product_context( $parent_id > 0 ? $parent_id : (int) $variation_id );
				$ctx['product_id']   = $parent_id > 0 ? $parent_id : (int) $variation_id;
				$ctx['variation_id'] = (int) $variation_id;
				$ctx['role']         = __( 'Variation image', 'accessproof-woo' );
				$ctx['position']     = 0;
				$ctx['view_number']  = 0;
				$variation_attrs     = self::variation_attributes( (int) $variation_id );
				if ( ! empty( $variation_attrs ) ) {
					$ctx['attributes'] = $variation_attrs;
				}
				$add_usage( $attachment_id, $ctx );
			}
			$paged++;
		} while ( $paged <= (int) $query->max_num_pages );

		// Duplicate-alt map (non-empty alt shared by 2+ unique images).
		$alt_groups = array();
		foreach ( $images as $attachment_id => $row ) {
			$norm = self::normalize( $row['alt'] );
			if ( '' !== $norm ) {
				$alt_groups[ $norm ][] = $attachment_id;
			}
		}

		$counts = array(
			'image_uses'     => $usages,
			'unique_images'  => count( $images ),
			'missing'        => 0,
			'filename_only'  => 0,
			'duplicated'     => 0,
			'title_repeated' => 0,
			'too_long'       => 0,
			'broken_refs'    => $broken,
			'decorative'     => 0,
			'with_issues'    => 0,
			'clean'          => 0,
		);

		foreach ( $images as $attachment_id => $row ) {
			$alt  = trim( $row['alt'] );
			$norm = self::normalize( $alt );

			if ( '' === $alt && ! empty( $row['decorative'] ) ) {
				// Intentionally decorative: empty alt is correct, not missing.
				$counts['decorative']++;
			} elseif ( '' === $alt ) {
				$row['issues'][] = 'missing';
				$counts['missing']++;
			} else {
				if ( self::is_filename_only_alt( $alt, $attachment_id ) ) {
					$row['issues'][] = 'filename_only';
					$counts['filename_only']++;
				}
				if ( isset( $alt_groups[ $norm ] ) && count( $alt_groups[ $norm ] ) > 1 ) {
					$row['issues'][] = 'duplicated';
					$counts['duplicated']++;
				}
				foreach ( $row['contexts'] as $ctx ) {
					if ( '' !== $norm && $norm === self::normalize( $ctx['title'] ) ) {
						$row['issues'][] = 'title_repeated';
						$counts['title_repeated']++;
						break;
					}
				}
				$length = function_exists( 'mb_strlen' ) ? mb_strlen( $alt, 'UTF-8' ) : strlen( $alt );
				if ( $length > 200 ) {
					$row['issues'][] = 'too_long';
					$counts['too_long']++;
				}
			}

			$weights = array(
				'missing'        => 100,
				'filename_only'  => 80,
				'title_repeated' => 60,
				'duplicated'     => 50,
				'too_long'       => 20,
			);
			foreach ( $row['issues'] as $issue ) {
				$row['priority'] = max( $row['priority'], $weights[ $issue ] );
			}

			if ( ! empty( $row['issues'] ) ) {
				$counts['with_issues']++;
				$row['suggestion'] = self::suggest_alt( $row );
			} else {
				$counts['clean']++;
			}
			$images[ $attachment_id ] = $row;
		}

		$rows = array_values(
			array_filter(
				$images,
				static function ( $row ) {
					return ! empty( $row['issues'] );
				}
			)
		);
		usort(
			$rows,
			static function ( $a, $b ) {
				if ( $a['priority'] !== $b['priority'] ) {
					return $b['priority'] - $a['priority'];
				}
				$title_a = isset( $a['contexts'][0]['title'] ) ? $a['contexts'][0]['title'] : '';
				$title_b = isset( $b['contexts'][0]['title'] ) ? $b['contexts'][0]['title'] : '';
				return strcasecmp( $title_a, $title_b );
			}
		);

		self::$audit_cache = array(
			'counts'                 => $counts,
			'rows'                   => $rows,
			'scanned_products'       => $scanned_products,
			'scanned_variations'     => $scanned_variations,
			'variations_with_images' => $variations_with_images,
			'truncated'              => $truncated,
			'statuses'               => $statuses,
			'generated_at'           => time(),
			'plugin_version'         => ACCESSPROOF_WOO_VERSION,
			'from_cache'             => false,
		);
		set_transient( ACCESSPROOF_WOO_AUDIT_TRANSIENT, self::$audit_cache, 6 * HOUR_IN_SECONDS );
		return self::$audit_cache;
	}

	/**
	 * Title, categories and attribute values for a product, used for
	 * context display and alt-text draft suggestions.
	 */
	private static function product_context( $product_id ) {
		$product_id = (int) $product_id;
		if ( isset( self::$context_cache[ $product_id ] ) ) {
			return self::$context_cache[ $product_id ];
		}
		$context = array(
			'product_id'   => $product_id,
			'variation_id' => 0,
			'title'        => get_the_title( $product_id ),
			'categories'   => array(),
			'attributes'   => array(),
			'role'         => '',
			'position'     => 0,
			'view_number'  => 0,
		);

		// Term/meta caches are primed in batches by audit_catalog(), so
		// these reads do not query per product. Deliberately no
		// wc_get_product() here: instantiating a WC object per product
		// (and again per variation parent) was the audit's N+1.
		$terms = wp_get_post_terms( $product_id, 'product_cat', array( 'fields' => 'names' ) );
		if ( is_array( $terms ) ) {
			$context['categories'] = array_values( $terms );
		}

		// Only single-valued attributes describe this product's image
		// (e.g. one colour/material). Multi-valued attributes are option
		// lists (every size) and would make drafts wrong; variation
		// images get their specific values from variation_attributes().
		$raw_attributes = get_post_meta( $product_id, '_product_attributes', true );
		if ( is_array( $raw_attributes ) ) {
			foreach ( $raw_attributes as $attribute ) {
				if ( ! is_array( $attribute ) || empty( $attribute['name'] ) ) {
					continue;
				}
				if ( ! empty( $attribute['is_taxonomy'] ) ) {
					$values = wp_get_post_terms( $product_id, (string) $attribute['name'], array( 'fields' => 'names' ) );
					$values = is_array( $values ) ? array_values( $values ) : array();
				} else {
					$values = array_filter( array_map( 'trim', explode( '|', isset( $attribute['value'] ) ? (string) $attribute['value'] : '' ) ) );
				}
				if ( 1 === count( $values ) ) {
					$value = trim( wp_strip_all_tags( (string) reset( $values ) ) );
					if ( '' !== $value ) {
						$context['attributes'][] = $value;
					}
				}
			}
		}

		$context['attributes']            = array_values( array_unique( $context['attributes'] ) );
		self::$context_cache[ $product_id ] = $context;
		return $context;
	}
	private static function variation_attributes( $variation_id ) {
		$values = array();
		$meta   = get_post_meta( $variation_id );
		if ( ! is_array( $meta ) ) {
			return $values;
		}
		foreach ( $meta as $key => $vals ) {
			if ( 0 !== strpos( $key, 'attribute_' ) || empty( $vals[0] ) ) {
				continue;
			}
			$taxonomy = substr( $key, strlen( 'attribute_' ) );
			$value    = (string) $vals[0];
			if ( taxonomy_exists( $taxonomy ) ) {
				$term = get_term_by( 'slug', $value, $taxonomy );
				if ( $term && ! is_wp_error( $term ) ) {
					$value = $term->name;
				}
			}
			$value = trim( wp_strip_all_tags( $value ) );
			if ( '' !== $value ) {
				$values[] = $value;
			}
		}
		return array_values( array_unique( $values ) );
	}

	private static function is_filename_only_alt( $alt, $attachment_id ) {
		$alt_trim = trim( $alt );
		// Alt that still carries a file extension.
		if ( preg_match( '/\.(jpe?g|png|gif|webp|avif|svg|bmp|tiff?)$/i', $alt_trim ) ) {
			return true;
		}
		// Camera / export patterns: IMG_1234, DSC-0042, PXL_20240101, screenshot 3.
		if ( preg_match( '/^(img|dsc|dscn|pxl|image|photo|picture|screenshot|untitled)[-_ ]?\d*$/i', $alt_trim ) ) {
			return true;
		}
		// Alt identical to the file name stem once punctuation is ignored.
		$file = get_attached_file( $attachment_id );
		if ( ! $file ) {
			$url  = wp_get_attachment_url( $attachment_id );
			$file = $url ? wp_parse_url( $url, PHP_URL_PATH ) : '';
		}
		if ( $file ) {
			$stem = pathinfo( basename( (string) $file ), PATHINFO_FILENAME );
			if ( '' !== $stem && self::normalize( $stem ) === self::normalize( $alt_trim ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Draft alt text from product name, attributes and categories.
	 * This is a starting point for merchant review, never auto-applied,
	 * and deliberately avoids repeating the product title alone.
	 */
	private static function suggest_alt( $row ) {
		$ctx   = isset( $row['contexts'][0] ) ? $row['contexts'][0] : array();
		$title = isset( $ctx['title'] ) ? trim( wp_strip_all_tags( $ctx['title'] ) ) : '';
		if ( '' === $title ) {
			$title = __( 'Product image', 'accessproof-woo' );
		}
		$title_norm = self::normalize( $title );
		$parts      = array( $title );

		$attributes = isset( $ctx['attributes'] ) ? $ctx['attributes'] : array();
		$added      = 0;
		foreach ( $attributes as $value ) {
			if ( $added >= 3 ) {
				break;
			}
			if ( false === strpos( $title_norm, self::normalize( $value ) ) ) {
				$parts[] = $value;
				$added++;
			}
		}

		$categories = isset( $ctx['categories'] ) ? $ctx['categories'] : array();
		foreach ( $categories as $category ) {
			if ( false === strpos( $title_norm, self::normalize( $category ) ) ) {
				$parts[] = $category;
				break;
			}
		}

		// Gallery images always carry their view number so the featured
		// image and first gallery image never get identical drafts.
		$view = isset( $ctx['view_number'] ) ? (int) $ctx['view_number'] : 0;
		if ( $view > 1 ) {
			/* translators: %d: image position in the product gallery. */
			$parts[] = sprintf( __( 'view %d', 'accessproof-woo' ), $view );
		}

		$suggestion = implode( ' – ', $parts );
		if ( self::normalize( $suggestion ) === $title_norm ) {
			// Draft-only differentiator; the merchant is told to check
			// every draft against the actual photo before approving.
			$suggestion .= ' – ' . __( 'shown in the online store', 'accessproof-woo' );
		}

		$length = function_exists( 'mb_strlen' ) ? mb_strlen( $suggestion, 'UTF-8' ) : strlen( $suggestion );
		if ( $length > 150 ) {
			$suggestion = function_exists( 'mb_substr' )
				? mb_substr( $suggestion, 0, 150, 'UTF-8' )
				: substr( $suggestion, 0, 150 );
			$suggestion = rtrim( $suggestion, " \t\n\r\0\x0B-–—,;" );
		}
		return $suggestion;
	}

	public static function issue_label( $issue ) {
		$labels = array(
			'missing'        => __( 'Missing alt text', 'accessproof-woo' ),
			'filename_only'  => __( 'Filename-only alt text', 'accessproof-woo' ),
			'duplicated'     => __( 'Duplicated alt text', 'accessproof-woo' ),
			'title_repeated' => __( 'Alt repeats product title', 'accessproof-woo' ),
			'too_long'       => __( 'Alt over 200 characters', 'accessproof-woo' ),
		);
		return isset( $labels[ $issue ] ) ? $labels[ $issue ] : $issue;
	}

	/* -----------------------------------------------------------------
	 * Accessibility statement check + generator
	 * ----------------------------------------------------------------- */

	/**
	 * Look for an accessibility statement in published pages, navigation
	 * menus (including footer locations), FSE template parts and
	 * text/block widgets. Pages are found with a targeted title/slug/
	 * content query plus common statement slugs, so stores with far
	 * more than 200 pages are covered (evidence capped at 50 rows).
	 * Detection terms are English only ("accessibility" /
	 * "accessibility statement"): a statement published only under a
	 * non-English title/slug (e.g. Barrierefreiheit, accessibilité)
	 * will be missed, and that limit is shown to the merchant.
	 * "Not detected" means not found in those places — a statement could
	 * still exist in a theme template, PDF or external page, which this
	 * check cannot see. That limitation is shown to the merchant.
	 * Results are transient-cached for 6 hours (see invalidate_caches).
	 */
	public static function check_statement() {
		if ( null !== self::$statement_cache ) {
			return self::$statement_cache;
		}
		$cached = get_transient( ACCESSPROOF_WOO_STATEMENT_TRANSIENT );
		if ( is_array( $cached ) && isset( $cached['detected'], $cached['evidence'] ) ) {
			self::$statement_cache = $cached;
			return self::$statement_cache;
		}
		$evidence = array();
		$seen     = array();

		// Published pages via targeted query (not "first 200 pages"):
		// title/slug mentioning accessibility, slug mentioning a
		// statement, or content mentioning an accessibility statement.
		global $wpdb;
		$like_accessibility = '%' . $wpdb->esc_like( 'accessibility' ) . '%';
		$like_statement     = '%' . $wpdb->esc_like( 'accessibility statement' ) . '%';
		$like_statement_slug = '%' . $wpdb->esc_like( 'accessibility-statement' ) . '%';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- targeted lookup; no WP_Query equivalent for title/slug/content LIKE.
		$page_ids = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT ID FROM {$wpdb->posts}
				WHERE post_type = 'page' AND post_status = 'publish'
				AND ( post_title LIKE %s OR post_name LIKE %s OR post_name LIKE %s
					OR post_content LIKE %s OR post_content LIKE %s )
				ORDER BY ID ASC LIMIT 50",
				$like_accessibility,
				$like_accessibility,
				$like_statement_slug,
				$like_statement,
				$like_statement_slug
			)
		);
		$page_ids = is_array( $page_ids ) ? array_map( 'intval', $page_ids ) : array();
		// Common statement slugs, in case titles/content use other words.
		foreach ( array( 'accessibility', 'accessibility-statement', 'accessibility-policy', 'accessibility-information', 'statement-of-accessibility' ) as $slug ) {
			$page = get_page_by_path( $slug, OBJECT, 'page' );
			if ( $page && 'publish' === $page->post_status ) {
				$page_ids[] = (int) $page->ID;
			}
		}
		$page_ids = array_values( array_unique( $page_ids ) );
		if ( ! empty( $page_ids ) ) {
			_prime_post_caches( $page_ids, false, false );
		}
		foreach ( $page_ids as $page_id ) {
			$title   = get_the_title( $page_id );
			$slug    = (string) get_post_field( 'post_name', $page_id );
			$content = (string) get_post_field( 'post_content', $page_id );
			$hit     = false !== stripos( $title, 'accessibility' )
				|| false !== stripos( $slug, 'accessibility' )
				|| false !== stripos( $content, 'accessibility statement' )
				|| false !== stripos( $content, 'accessibility-statement' );
			if ( $hit && ! isset( $seen[ 'page:' . $page_id ] ) ) {
				$seen[ 'page:' . $page_id ] = true;
				$evidence[] = array(
					'source' => __( 'Published page', 'accessproof-woo' ),
					'label'  => $title,
					'url'    => get_permalink( $page_id ),
					'edit'   => get_edit_post_link( $page_id, 'raw' ),
				);
			}
		}

		// Menus, with footer locations called out.
		$footer_menu_ids = array();
		$locations       = get_nav_menu_locations();
		if ( is_array( $locations ) ) {
			foreach ( $locations as $location => $menu_id ) {
				if ( false !== stripos( (string) $location, 'footer' ) && $menu_id ) {
					$footer_menu_ids[] = (int) $menu_id;
				}
			}
		}
		$menus = wp_get_nav_menus();
		if ( is_array( $menus ) ) {
			foreach ( $menus as $menu ) {
				$items = wp_get_nav_menu_items( $menu->term_id );
				if ( ! is_array( $items ) ) {
					continue;
				}
				foreach ( $items as $item ) {
					$title = isset( $item->title ) ? (string) $item->title : '';
					$url   = isset( $item->url ) ? (string) $item->url : '';
					if ( false !== stripos( $title, 'accessibility' ) || false !== stripos( $url, 'accessibility' ) ) {
						$evidence[] = array(
							'source' => in_array( (int) $menu->term_id, $footer_menu_ids, true )
								? __( 'Footer menu link', 'accessproof-woo' )
								: __( 'Menu link', 'accessproof-woo' ),
							'label'  => '' !== $title ? $title : $url,
							'url'    => $url,
							'edit'   => admin_url( 'nav-menus.php?action=edit&menu=' . (int) $menu->term_id ),
						);
					}
				}
			}
		}

		// Text / block / custom-HTML widgets (often where footer links live).
		foreach ( array( 'widget_block', 'widget_text', 'widget_custom_html' ) as $option ) {
			$value = get_option( $option );
			if ( empty( $value ) ) {
				continue;
			}
			$flat = is_string( $value ) ? $value : (string) wp_json_encode( $value );
			if ( false !== stripos( $flat, 'accessibility statement' ) || false !== stripos( $flat, 'accessibility-statement' ) ) {
				$evidence[] = array(
					'source' => __( 'Widget content', 'accessproof-woo' ),
					'label'  => __( 'Accessibility statement mentioned in a widget', 'accessproof-woo' ),
					'url'    => '',
					'edit'   => admin_url( 'widgets.php' ),
				);
				break;
			}
		}

		// FSE template parts (footer/header parts often hold the link).
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- targeted lookup as above.
		$part_ids = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT ID FROM {$wpdb->posts}
				WHERE post_type = 'wp_template_part' AND post_status = 'publish'
				AND ( post_content LIKE %s OR post_content LIKE %s )
				ORDER BY ID ASC LIMIT 20",
				$like_statement,
				$like_statement_slug
			)
		);
		if ( is_array( $part_ids ) && ! empty( $part_ids ) ) {
			$evidence[] = array(
				'source' => __( 'Template part (footer/header)', 'accessproof-woo' ),
				'label'  => __( 'Accessibility statement mentioned in a template part', 'accessproof-woo' ),
				'url'    => '',
				'edit'   => admin_url( 'site-editor.php' ),
			);
		}

		self::$statement_cache = array(
			'detected' => ! empty( $evidence ),
			'evidence' => $evidence,
		);
		set_transient( ACCESSPROOF_WOO_STATEMENT_TRANSIENT, self::$statement_cache, 6 * HOUR_IN_SECONDS );
		return self::$statement_cache;
	}

	/**
	 * Honest draft statement built from actual findings. It lists known
	 * limitations and manual-review items and never claims compliance.
	 */
	public static function build_statement_html( $store_name, $contact_email, $response_days, $extra_limitations ) {
		$audit     = self::audit_catalog();
		$counts    = $audit['counts'];
		$statement = self::check_statement();
		$today     = date_i18n( get_option( 'date_format' ) );

		$limitations = array();
		if ( $counts['missing'] > 0 ) {
			$limitations[] = sprintf(
				/* translators: %d: number of images. */
				_n( '%d product image currently has no alternative text, so screen-reader users may miss product information conveyed by that image. We are working through a prioritised fix list.', '%d product images currently have no alternative text, so screen-reader users may miss product information conveyed by those images. We are working through a prioritised fix list.', $counts['missing'], 'accessproof-woo' ),
				$counts['missing']
			);
		}
		if ( $counts['filename_only'] > 0 ) {
			$limitations[] = sprintf(
				/* translators: %d: number of images. */
				_n( '%d product image uses a file name instead of descriptive alternative text.', '%d product images use file names instead of descriptive alternative text.', $counts['filename_only'], 'accessproof-woo' ),
				$counts['filename_only']
			);
		}
		if ( $counts['duplicated'] > 0 ) {
			$limitations[] = sprintf(
				/* translators: %d: number of images. */
				_n( '%d product image shares identical alternative text with other images, which can make products hard to tell apart with a screen reader.', '%d product images share identical alternative text with other images, which can make products hard to tell apart with a screen reader.', $counts['duplicated'], 'accessproof-woo' ),
				$counts['duplicated']
			);
		}
		if ( $counts['title_repeated'] > 0 ) {
			$limitations[] = sprintf(
				/* translators: %d: number of images. */
				_n( '%d product image repeats the product title as alternative text instead of describing the image.', '%d product images repeat the product title as alternative text instead of describing the image.', $counts['title_repeated'], 'accessproof-woo' ),
				$counts['title_repeated']
			);
		}
		if ( ! empty( $counts['too_long'] ) ) {
			$limitations[] = sprintf(
				/* translators: %d: number of images. */
				_n( '%d product image has alternative text over 200 characters, which can be cumbersome with a screen reader.', '%d product images have alternative text over 200 characters, which can be cumbersome with a screen reader.', $counts['too_long'], 'accessproof-woo' ),
				$counts['too_long']
			);
		}
		if ( ! empty( $counts['broken_refs'] ) ) {
			$limitations[] = sprintf(
				/* translators: %d: number of broken image references. */
				_n( '%d product image reference points to an attachment that no longer exists.', '%d product image references point to attachments that no longer exist.', $counts['broken_refs'], 'accessproof-woo' ),
				$counts['broken_refs']
			);
		}
		if ( ! empty( $audit['truncated'] ) ) {
			$limitations[] = __( 'Our catalog is larger than the automated check covers in one run, so the counts in this statement are partial and more issues may exist in the unscanned part of the catalog.', 'accessproof-woo' );
		}
		if ( empty( $limitations ) ) {
			$limitations[] = __( 'No catalog image alt-text issues were detected in our most recent automated check. Automated checks cannot cover everything, so the manual-review items below still apply.', 'accessproof-woo' );
		}
		if ( '' !== trim( (string) $extra_limitations ) ) {
			foreach ( preg_split( '/\r\n|\r|\n/', (string) $extra_limitations ) as $line ) {
				$line = trim( $line );
				if ( '' !== $line ) {
					$limitations[] = $line;
				}
			}
		}

		$manual = array(
			__( 'Keyboard-only navigation, visible focus and focus order across the shop, product pages, cart and checkout.', 'accessproof-woo' ),
			__( 'Colour contrast of text, buttons, prices, sale badges and form errors in our theme.', 'accessproof-woo' ),
			__( 'Checkout form labels, instructions and error messages with a screen reader, including payment fields provided by third parties.', 'accessproof-woo' ),
			__( 'Heading order and landmark structure produced by our theme and page builder.', 'accessproof-woo' ),
			__( 'Icon-only buttons and controls (cart, search, filters, gallery) having accessible names.', 'accessproof-woo' ),
			__( 'PDFs, documents and embedded third-party content (maps, videos, reviews, chat widgets).', 'accessproof-woo' ),
			__( 'Zoom to 200% and reflow on small screens without loss of content or function.', 'accessproof-woo' ),
		);

		// Bracketed placeholders must never publish unnoticed: they are
		// listed in a visible draft checklist at the top of the draft
		// and wrapped in <strong> where they occur.
		$placeholders = array();
		if ( '' === $contact_email ) {
			$placeholders[] = __( '[Add a monitored accessibility contact email before publishing.]', 'accessproof-woo' );
		}
		$placeholders[] = __( '[Add the relevant national enforcement body and link for your market before publishing.]', 'accessproof-woo' );

		$out   = array();
		$out[] = '<div class="accessproof-draft-checklist" style="border:2px solid #b32d2e;padding:12px 16px;margin-bottom:16px;">'
			. '<p><strong>' . esc_html__( 'DRAFT — DO NOT PUBLISH YET. This statement was generated as a draft only and is not publish-ready until every item below is completed and this box is deleted:', 'accessproof-woo' ) . '</strong></p><ul>'
			. '<li>' . esc_html__( 'Replace every [bracketed placeholder] with your real details.', 'accessproof-woo' ) . '</li>'
			. '<li>' . esc_html__( 'Check the known-limitations list against your store and add anything the automated check cannot see.', 'accessproof-woo' ) . '</li>'
			. '<li>' . esc_html__( 'Confirm the contact email is monitored and the reply aim is realistic.', 'accessproof-woo' ) . '</li>'
			. '<li>' . esc_html__( 'Delete this checklist box, then publish and link the statement from your footer.', 'accessproof-woo' ) . '</li>'
			. '</ul></div>';
		$out[] = '<p>' . sprintf(
			/* translators: 1: store name, 2: date. */
			esc_html__( 'This accessibility statement applies to %1$s. It was prepared on %2$s from an automated check of our product catalog and site content, plus the manual-review items listed below. It describes what we have detected and what we are still working on; it is not a claim of full compliance with any standard or law.', 'accessproof-woo' ),
			esc_html( $store_name ),
			esc_html( $today )
		) . '</p>';

		$out[] = '<h2>' . esc_html__( 'Our commitment', 'accessproof-woo' ) . '</h2>';
		$out[] = '<p>' . esc_html__( 'We want everyone to be able to browse, choose and buy from our store. We aim to align our store with the Web Content Accessibility Guidelines (WCAG) 2.2 at level AA, and we aim to re-check our catalog as products change. Where we fall short, we say so below.', 'accessproof-woo' ) . '</p>';

		$out[] = '<h2>' . esc_html__( 'Known limitations', 'accessproof-woo' ) . '</h2>';
		$out[] = '<ul>';
		foreach ( $limitations as $item ) {
			$out[] = '<li>' . esc_html( $item ) . '</li>';
		}
		$out[] = '</ul>';

		$out[] = '<h2>' . esc_html__( 'Still to be reviewed manually', 'accessproof-woo' ) . '</h2>';
		$out[] = '<p>' . esc_html__( 'Automated checks cannot judge the following, so we review them by hand and update this statement as we go:', 'accessproof-woo' ) . '</p>';
		$out[] = '<ul>';
		foreach ( $manual as $item ) {
			$out[] = '<li>' . esc_html( $item ) . '</li>';
		}
		$out[] = '</ul>';

		$out[] = '<h2>' . esc_html__( 'Feedback and contact', 'accessproof-woo' ) . '</h2>';
		if ( '' !== $contact_email ) {
			$out[] = '<p>' . sprintf(
				/* translators: 1: email address (linked), 2: number of working days. */
				esc_html__( 'If you find a barrier on this store, or need product information in another format, email %1$s. We aim to reply within %2$d working days.', 'accessproof-woo' ),
				'<a href="mailto:' . esc_attr( $contact_email ) . '">' . esc_html( $contact_email ) . '</a>',
				(int) $response_days
			) . '</p>';
		} else {
			$out[] = '<p>' . esc_html__( 'If you find a barrier on this store, or need product information in another format, please contact us using the details on our contact page.', 'accessproof-woo' )
				. ' <strong>' . esc_html__( '[Add a monitored accessibility contact email before publishing.]', 'accessproof-woo' ) . '</strong></p>';
		}

		$out[] = '<h2>' . esc_html__( 'Enforcement', 'accessproof-woo' ) . '</h2>';
		$out[] = '<p>' . esc_html__( 'If you are not satisfied with our response, you may be able to raise the issue with the accessibility enforcement body in your country.', 'accessproof-woo' )
			. ' <strong>' . esc_html__( '[Add the relevant national enforcement body and link for your market before publishing.]', 'accessproof-woo' ) . '</strong></p>';

		$out[] = '<h2>' . esc_html__( 'How this statement was prepared', 'accessproof-woo' ) . '</h2>';
		$scope_label = in_array( 'draft', $audit['statuses'], true )
			? __( 'published, draft and private products', 'accessproof-woo' )
			: __( 'published products', 'accessproof-woo' );
		$out[] = '<p>' . sprintf(
			/* translators: 1: number of products, 2: product scope, 3: number of images, 4: statement detection result. */
			esc_html__( 'Prepared with AccessProof for WooCommerce from a local check of %1$d products (%2$s) and %3$d unique product images. An existing accessibility statement was %4$s in published pages, menus, template parts and widgets at the time of the check. Coverage is limited to catalog data and page content; theme templates and third-party services need separate manual review.', 'accessproof-woo' ),
			(int) $audit['scanned_products'],
			esc_html( $scope_label ),
			(int) $counts['unique_images'],
			$statement['detected']
				? esc_html__( 'detected', 'accessproof-woo' )
				: esc_html__( 'not detected', 'accessproof-woo' )
		) . '</p>';
		$out[] = '<p><em>' . esc_html__( 'Continuous technical baseline monitoring. Not legal advice or a legal audit.', 'accessproof-woo' ) . '</em></p>';

		return implode( "\n", $out );
	}

	/* -----------------------------------------------------------------
	 * Checkout & template basics (honest, API-level coverage)
	 * ----------------------------------------------------------------- */

	/**
	 * What can be detected safely through WordPress/WooCommerce APIs,
	 * plus explicit manual-review rows for everything that needs a
	 * rendered page and a human. No theme surgery, no loopback fetches.
	 */
	public static function checkout_checks() {
		$rows = array();

		if ( ! self::woo_active() ) {
			$rows[] = array(
				'check'  => __( 'WooCommerce active', 'accessproof-woo' ),
				'result' => 'not_detected',
				'detail' => __( 'WooCommerce is not active, so checkout and template checks cannot run. Catalog checks still work on existing product data.', 'accessproof-woo' ),
			);
			return $rows;
		}

		// Checkout page: block vs shortcode changes how labels/errors render.
		$checkout_id = function_exists( 'wc_get_page_id' ) ? (int) wc_get_page_id( 'checkout' ) : 0;
		if ( $checkout_id > 0 ) {
			$content  = (string) get_post_field( 'post_content', $checkout_id );
			$is_block = function_exists( 'has_block' ) && has_block( 'woocommerce/checkout', $content );
			$is_code  = has_shortcode( $content, 'woocommerce_checkout' );
			$rows[]   = array(
				'check'  => __( 'Checkout page found', 'accessproof-woo' ),
				'result' => 'detected',
				'detail' => $is_block
					? __( 'Checkout uses the WooCommerce Checkout block. Labels and errors are rendered by the block; test them with a screen reader and keyboard before relying on this check.', 'accessproof-woo' )
					: ( $is_code
						? __( 'Checkout uses the [woocommerce_checkout] shortcode. Field labels below come from WooCommerce field definitions; your theme decides how they are rendered.', 'accessproof-woo' )
						: __( 'Checkout page exists but neither the Checkout block nor the shortcode was detected in its content. A page builder or custom template may be in use — manual review needed.', 'accessproof-woo' ) ),
			);
		} else {
			$rows[] = array(
				'check'  => __( 'Checkout page found', 'accessproof-woo' ),
				'result' => 'not_detected',
				'detail' => __( 'No WooCommerce checkout page is configured (WooCommerce → Settings → Advanced).', 'accessproof-woo' ),
			);
		}

		// Checkout field labels from WooCommerce definitions.
		try {
			$checkout = WC()->checkout();
			$fields   = $checkout ? $checkout->get_checkout_fields() : array();
		} catch ( Throwable $e ) {
			$fields = array();
		}
		if ( is_array( $fields ) && ! empty( $fields ) ) {
			$total   = 0;
			$missing = array();
			foreach ( $fields as $section => $section_fields ) {
				if ( ! is_array( $section_fields ) ) {
					continue;
				}
				foreach ( $section_fields as $key => $field ) {
					$type = isset( $field['type'] ) ? (string) $field['type'] : 'text';
					if ( 'hidden' === $type ) {
						continue;
					}
					$total++;
					$label = isset( $field['label'] ) ? trim( wp_strip_all_tags( (string) $field['label'] ) ) : '';
					if ( '' === $label ) {
						$missing[] = $section . '.' . $key . ( ! empty( $field['required'] ) ? ' (' . __( 'required', 'accessproof-woo' ) . ')' : '' );
					}
				}
			}
			$rows[] = array(
				'check'  => __( 'Checkout fields have labels', 'accessproof-woo' ),
				'result' => empty( $missing ) ? 'detected' : 'issue',
				'detail' => empty( $missing )
					/* translators: %d: number of checkout fields. */
					? sprintf( __( 'All %d non-hidden checkout fields define a label in WooCommerce. Whether each label is visibly rendered and programmatically associated depends on your theme/checkout type — verify on the live checkout.', 'accessproof-woo' ), $total )
					/* translators: 1: number of fields, 2: field list. */
					: sprintf( __( '%1$d checkout fields define no label: %2$s. Placeholder-only fields are a common barrier; add real labels via your checkout customisation.', 'accessproof-woo' ), count( $missing ), implode( ', ', $missing ) ),
			);
		} else {
			$rows[] = array(
				'check'  => __( 'Checkout fields have labels', 'accessproof-woo' ),
				'result' => 'manual',
				'detail' => __( 'Checkout field definitions could not be read in wp-admin (common with block checkout). Review labels on the live checkout instead.', 'accessproof-woo' ),
			);
		}

		// Heading order inside shop page + one sample product description.
		$heading_sources = array();
		$shop_id         = function_exists( 'wc_get_page_id' ) ? (int) wc_get_page_id( 'shop' ) : 0;
		if ( $shop_id > 0 ) {
			$heading_sources[] = array(
				'label'   => __( 'Shop page content', 'accessproof-woo' ),
				'content' => (string) get_post_field( 'post_content', $shop_id ),
			);
		}
		$sample = get_posts(
			array(
				'post_type'      => 'product',
				'post_status'    => 'publish',
				'posts_per_page' => 1,
				'fields'         => 'ids',
			)
		);
		if ( ! empty( $sample ) ) {
			$heading_sources[] = array(
				'label'   => sprintf(
					/* translators: %s: product title. */
					__( 'Sample product description (%s)', 'accessproof-woo' ),
					get_the_title( $sample[0] )
				),
				'content' => (string) get_post_field( 'post_content', $sample[0] ),
			);
		}
		if ( empty( $heading_sources ) ) {
			$rows[] = array(
				'check'  => __( 'Heading order in page content', 'accessproof-woo' ),
				'result' => 'manual',
				'detail' => __( 'No shop page or published product content to inspect. Theme headings cannot be checked from wp-admin.', 'accessproof-woo' ),
			);
		}
		foreach ( $heading_sources as $source ) {
			$levels = array();
			if ( preg_match_all( '/<h([1-6])[\s>]/i', $source['content'], $matches ) ) {
				$levels = array_map( 'intval', $matches[1] );
			}
			if ( empty( $levels ) ) {
				$rows[] = array(
					'check'  => $source['label'],
					'result' => 'manual',
					'detail' => __( 'No headings found in the stored content. Headings added by your theme or builder are not visible to this check.', 'accessproof-woo' ),
				);
				continue;
			}
			$skips = 0;
			for ( $i = 1; $i < count( $levels ); $i++ ) {
				if ( $levels[ $i ] > $levels[ $i - 1 ] + 1 ) {
					$skips++;
				}
			}
			$h1_count = count( array_filter( $levels, static function ( $l ) { return 1 === $l; } ) );
			$sequence = 'h' . implode( ' → h', $levels );
			$rows[]   = array(
				'check'  => $source['label'],
				'result' => ( $skips > 0 || $h1_count > 1 ) ? 'issue' : 'detected',
				'detail' => sprintf(
					/* translators: 1: heading sequence, 2: skipped levels, 3: h1 count. */
					__( 'Stored content headings: %1$s. Skipped levels: %2$d. H1s in content: %3$d (your theme usually adds the page H1, so an extra content H1 can duplicate it). Theme/template headings are not included.', 'accessproof-woo' ),
					$sequence,
					$skips,
					$h1_count
				),
			);
		}

		// Icon-only controls: only a weak proxy is available via APIs.
		$empty_menu_titles = 0;
		$menus             = wp_get_nav_menus();
		if ( is_array( $menus ) ) {
			foreach ( $menus as $menu ) {
				$items = wp_get_nav_menu_items( $menu->term_id );
				if ( ! is_array( $items ) ) {
					continue;
				}
				foreach ( $items as $item ) {
					if ( '' === trim( (string) $item->title ) ) {
						$empty_menu_titles++;
					}
				}
			}
		}
		$rows[] = array(
			'check'  => __( 'Icon-only controls have accessible names', 'accessproof-woo' ),
			'result' => $empty_menu_titles > 0 ? 'issue' : 'manual',
			'detail' => $empty_menu_titles > 0
				/* translators: %d: number of menu items. */
				? sprintf( __( '%d menu items have empty titles, which often render as icon-only links with no accessible name. Check them, plus cart/search/filter/gallery icons, on the live store.', 'accessproof-woo' ), $empty_menu_titles )
				: __( 'No empty-titled menu items detected. Cart, search, filter and gallery icon buttons are rendered by your theme and cannot be verified from wp-admin — check their accessible names manually.', 'accessproof-woo' ),
		);

		$rows[] = array(
			'check'  => __( 'Checkout errors are announced and described', 'accessproof-woo' ),
			'result' => 'manual',
			'detail' => __( 'Submit the live checkout with missing/invalid details using keyboard and a screen reader. Errors should be listed, linked to fields, and not conveyed by colour alone. Payment-provider fields need the same test.', 'accessproof-woo' ),
		);

		return $rows;
	}

	/* -----------------------------------------------------------------
	 * License validation (optional paid external service)
	 * ----------------------------------------------------------------- */

	/**
	 * Validate a license key against the AccessProof service.
	 * Sends only the key and this site's home URL. Fails gracefully:
	 * network problems never break wp-admin or the free features.
	 *
	 * @return array{status:string,message:string,plan:string}
	 */
	public static function validate_license( $license_key ) {
		$response = wp_remote_post(
			ACCESSPROOF_WOO_VALIDATE_URL,
			array(
				'timeout'   => 10,
				'sslverify' => true,
				'headers'   => array( 'Content-Type' => 'application/json' ),
				'body'      => wp_json_encode(
					array(
						'license_key' => $license_key,
						'site_url'    => home_url( '/' ),
						'plugin'      => 'accessproof-woo',
						'version'     => ACCESSPROOF_WOO_VERSION,
					)
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return array(
				'status'  => 'unreachable',
				'message' => __( 'The license service could not be reached, so your key has not been checked yet — this does not mean the key is wrong. Your key is saved; free features are unaffected. Try “Validate now” again later.', 'accessproof-woo' ),
				'plan'    => '',
			);
		}

		$code   = (int) wp_remote_retrieve_response_code( $response );
		$body   = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		$reason = is_array( $body ) && isset( $body['reason'] ) ? sanitize_key( (string) $body['reason'] ) : '';

		if ( 200 === $code && is_array( $body ) && ! empty( $body['valid'] ) ) {
			$registered = self::register_site( $license_key );
			return array(
				'status'     => 'valid',
				'message'    => $registered
					? __( 'License validated and this site is registered for the AccessProof founding pilot. Monitoring and evidence packs are being onboarded for founding-pilot stores; we will contact you to activate them. Free features keep working locally in the meantime.', 'accessproof-woo' )
					: __( 'License validated. Site registration did not complete just now, so founding-pilot onboarding is not finished yet — press “Validate now” again later to retry registration. Free features are unaffected.', 'accessproof-woo' ),
				'plan'       => isset( $body['plan'] ) ? sanitize_text_field( (string) $body['plan'] ) : ( isset( $body['tier'] ) ? sanitize_text_field( (string) $body['tier'] ) : '' ),
				'registered' => $registered,
			);
		}
		// Service-side configuration problems are NOT an invalid key and
		// must never be reported to a paying customer as one.
		if ( in_array( $reason, array( 'not_configured', 'not_yet_configured', 'service_not_configured' ), true ) || 503 === $code ) {
			return array(
				'status'  => 'not_configured',
				'message' => __( 'Your key is saved, but the AccessProof license service is not fully configured yet (founding-pilot onboarding), so the key could not be checked. This does not mean your key is wrong. Free features are unaffected; try “Validate now” again later or contact hi@omnilert.tech.', 'accessproof-woo' ),
				'plan'    => '',
			);
		}
		if ( in_array( $reason, array( 'invalid', 'not_found', 'expired', 'not_active', 'revoked' ), true )
			|| in_array( $code, array( 401, 403, 404 ), true ) ) {
			return array(
				'status'  => 'invalid',
				'message' => __( 'That license key was not recognised for this store. Check the key, or the store URL on your subscription. Free features are unaffected.', 'accessproof-woo' ),
				'plan'    => '',
			);
		}
		return array(
			'status'  => 'unreachable',
			'message' => __( 'The license service returned an unexpected response, so your key has not been checked yet — this does not mean the key is wrong. Your key is saved; free features are unaffected.', 'accessproof-woo' ),
			'plan'    => '',
		);
	}

	/**
	 * Register this site for founding-pilot monitoring after a valid
	 * license. Sends only the license key and home URL. Failure is
	 * graceful: validation still counts, registration retries on the
	 * next "Validate now".
	 */
	private static function register_site( $license_key ) {
		$response = wp_remote_post(
			ACCESSPROOF_WOO_REGISTER_URL,
			array(
				'timeout'   => 10,
				'sslverify' => true,
				'headers'   => array( 'Content-Type' => 'application/json' ),
				'body'      => wp_json_encode(
					array(
						'license_key' => $license_key,
						'site_url'    => home_url( '/' ),
					)
				),
			)
		);
		if ( is_wp_error( $response ) ) {
			return false;
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		return $code >= 200 && $code < 300;
	}
	private static function license_notice_code( $result ) {
		if ( 'valid' === $result['status'] && empty( $result['registered'] ) ) {
			return 'license_valid_unregistered';
		}
		return 'license_' . $result['status'];
	}

	private static function store_license_result( $result ) {
		update_option(
			ACCESSPROOF_WOO_LICENSE_OPTION,
			array(
				'status'     => $result['status'],
				'plan'       => $result['plan'],
				'registered' => ! empty( $result['registered'] ),
				'checked_at' => time(),
			),
			false
		);
	}

	/* -----------------------------------------------------------------
	 * Form handlers (capability + nonce on every write)
	 * ----------------------------------------------------------------- */

	public static function handle_approve_alts() {
		self::require_capability();
		check_admin_referer( 'accessproof_approve_alts' );

		$drafts = isset( $_POST['alt_draft'] ) && is_array( $_POST['alt_draft'] )
			? map_deep( wp_unslash( $_POST['alt_draft'] ), 'sanitize_text_field' ) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- sanitized via map_deep.
			: array();
		$decorative = isset( $_POST['decorative'] ) && is_array( $_POST['decorative'] )
			? array_map( 'absint', array_keys( wp_unslash( $_POST['decorative'] ) ) ) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- absint per key.
			: array();

		if ( isset( $_POST['approve_single'] ) ) {
			$ids = array( absint( wp_unslash( $_POST['approve_single'] ) ) );
		} elseif ( isset( $_POST['selected'] ) && is_array( $_POST['selected'] ) ) {
			$ids = array_map( 'absint', wp_unslash( $_POST['selected'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- absint per item.
		} else {
			$ids = array();
		}

		$updated = 0;
		$skipped = 0;
		foreach ( array_unique( $ids ) as $attachment_id ) {
			if ( $attachment_id <= 0 || 'attachment' !== get_post_type( $attachment_id ) ) {
				$skipped++;
				continue;
			}
			// Object-level check: shop-manager audit access alone must not
			// allow writing alt text to arbitrary attachments.
			if ( ! current_user_can( 'edit_post', $attachment_id ) ) {
				$skipped++;
				continue;
			}
			if ( in_array( $attachment_id, $decorative, true ) ) {
				// Intentionally decorative: empty alt, explicitly marked.
				update_post_meta( $attachment_id, '_wp_attachment_image_alt', '' );
				update_post_meta( $attachment_id, '_accessproof_decorative', 1 );
				$updated++;
				continue;
			}
			$text = isset( $drafts[ $attachment_id ] ) ? trim( (string) $drafts[ $attachment_id ] ) : '';
			if ( '' === $text ) {
				$skipped++;
				continue;
			}
			update_post_meta( $attachment_id, '_wp_attachment_image_alt', $text );
			delete_post_meta( $attachment_id, '_accessproof_decorative' );
			$updated++;
		}
		self::invalidate_caches();

		self::redirect_with_notice(
			'accessproof-woo-drafts',
			$updated > 0 ? 'alts_updated' : 'alts_none',
			array(
				'apw_updated' => $updated,
				'apw_skipped' => $skipped,
			)
		);
	}

	public static function handle_refresh_audit() {
		self::require_capability();
		check_admin_referer( 'accessproof_refresh_audit' );
		self::invalidate_caches();
		$page = isset( $_POST['return_page'] ) ? sanitize_key( wp_unslash( $_POST['return_page'] ) ) : 'accessproof-woo';
		if ( ! in_array( $page, array( 'accessproof-woo', 'accessproof-woo-drafts', 'accessproof-woo-statement' ), true ) ) {
			$page = 'accessproof-woo';
		}
		self::redirect_with_notice( $page, 'audit_refreshed' );
	}
	public static function handle_save_settings() {
		self::require_capability();
		check_admin_referer( 'accessproof_save_settings' );

		$settings    = self::settings();
		$old_key     = (string) $settings['license_key'];
		// Preserve key characters sanitize_text_field would mangle; only
		// strip whitespace/control characters.
		$posted_key  = isset( $_POST['license_key'] )
			? trim( preg_replace( '/[\s\x00-\x1F\x7F]+/', '', wp_unslash( $_POST['license_key'] ) ) ) // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- whitespace/control stripped above.
			: '';
		$clear_key   = ! empty( $_POST['clear_license_key'] );
		$key_changed = false;

		// License overwrite/clear is administrator-only, even though shop
		// managers may view settings and run audits.
		if ( ( $clear_key || ( '' !== $posted_key && $posted_key !== $old_key ) ) && ! current_user_can( 'manage_options' ) ) {
			self::redirect_with_notice( 'accessproof-woo-settings', 'license_forbidden' );
		}

		$posted_email = isset( $_POST['contact_email'] ) ? trim( wp_unslash( $_POST['contact_email'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- validated with is_email below.
		if ( '' !== $posted_email && ! is_email( $posted_email ) ) {
			// Never silently blank an invalid email.
			self::redirect_with_notice( 'accessproof-woo-settings', 'email_invalid' );
		}
		$settings['contact_email']  = '' !== $posted_email ? sanitize_email( $posted_email ) : '';
		$old_include_drafts         = ! empty( $settings['include_drafts'] );
		$settings['include_drafts'] = ! empty( $_POST['include_drafts'] ) ? 1 : 0;

		if ( $clear_key ) {
			$settings['license_key'] = '';
			delete_option( ACCESSPROOF_WOO_LICENSE_OPTION );
		} elseif ( '' !== $posted_key && $posted_key !== $old_key ) {
			$settings['license_key'] = $posted_key;
			$key_changed             = true;
		}
		// Empty key field means "keep the saved key" (it is never re-displayed).

		self::save_settings( $settings );
		if ( $old_include_drafts !== (bool) $settings['include_drafts'] ) {
			self::invalidate_caches();
		}

		if ( $key_changed ) {
			$result = self::validate_license( $settings['license_key'] );
			self::store_license_result( $result );
			self::redirect_with_notice( 'accessproof-woo-settings', self::license_notice_code( $result ) );
		}
		self::redirect_with_notice( 'accessproof-woo-settings', 'settings_saved' );
	}
	public static function handle_validate_license() {
		self::require_manage_options();
		check_admin_referer( 'accessproof_validate_license' );
		$settings = self::settings();
		if ( '' === (string) $settings['license_key'] ) {
			self::redirect_with_notice( 'accessproof-woo-settings', 'license_missing' );
		}
		$result = self::validate_license( (string) $settings['license_key'] );
		self::store_license_result( $result );
		self::redirect_with_notice( 'accessproof-woo-settings', self::license_notice_code( $result ) );
	}

	public static function handle_create_statement() {
		self::require_capability();
		if ( ! current_user_can( 'edit_pages' ) ) {
			wp_die( esc_html__( 'You need the edit_pages capability to create a draft accessibility statement page.', 'accessproof-woo' ) );
		}
		check_admin_referer( 'accessproof_create_statement' );

		$store_name    = isset( $_POST['store_name'] ) ? sanitize_text_field( wp_unslash( $_POST['store_name'] ) ) : get_bloginfo( 'name' );
		$contact_email = isset( $_POST['contact_email'] ) ? sanitize_email( wp_unslash( $_POST['contact_email'] ) ) : '';
		$response_days = isset( $_POST['response_days'] ) ? max( 1, min( 30, absint( wp_unslash( $_POST['response_days'] ) ) ) ) : 5;
		$limitations   = isset( $_POST['extra_limitations'] ) ? sanitize_textarea_field( wp_unslash( $_POST['extra_limitations'] ) ) : '';

		$content = self::build_statement_html( $store_name, $contact_email, $response_days, $limitations );
		$page_id = wp_insert_post(
			array(
				'post_type'    => 'page',
				'post_status'  => 'draft',
				'post_title'   => __( 'Accessibility Statement', 'accessproof-woo' ),
				'post_name'    => 'accessibility-statement',
				'post_content' => $content,
			),
			true
		);

		if ( is_wp_error( $page_id ) || ! $page_id ) {
			self::redirect_with_notice( 'accessproof-woo-statement', 'statement_failed' );
		}
		update_post_meta( $page_id, '_accessproof_generated', 1 );
		update_post_meta( $page_id, '_accessproof_generated_at', time() );
		// Draft-only: bracketed placeholders + checklist must be cleared
		// by a human before publishing (see build_statement_html()).
		update_post_meta( $page_id, '_accessproof_placeholders_pending', 1 );
		self::invalidate_caches();

		wp_safe_redirect(
			add_query_arg(
				array(
					'post'       => (int) $page_id,
					'action'     => 'edit',
					'apw_notice' => 'statement_created',
				),
				admin_url( 'post.php' )
			)
		);
		exit;
	}

	/* -----------------------------------------------------------------
	 * Admin screens
	 * ----------------------------------------------------------------- */

	public static function register_menus() {
		$cap = self::capability();
		add_menu_page(
			__( 'AccessProof for WooCommerce', 'accessproof-woo' ),
			__( 'AccessProof', 'accessproof-woo' ),
			$cap,
			'accessproof-woo',
			array( __CLASS__, 'render_dashboard' ),
			'dashicons-universal-access-alt',
			58
		);
		add_submenu_page( 'accessproof-woo', __( 'Catalog audit', 'accessproof-woo' ), __( 'Catalog audit', 'accessproof-woo' ), $cap, 'accessproof-woo', array( __CLASS__, 'render_dashboard' ) );
		add_submenu_page( 'accessproof-woo', __( 'Alt-text drafts', 'accessproof-woo' ), __( 'Alt-text drafts', 'accessproof-woo' ), $cap, 'accessproof-woo-drafts', array( __CLASS__, 'render_drafts' ) );
		add_submenu_page( 'accessproof-woo', __( 'Accessibility statement', 'accessproof-woo' ), __( 'Statement', 'accessproof-woo' ), $cap, 'accessproof-woo-statement', array( __CLASS__, 'render_statement' ) );
		add_submenu_page( 'accessproof-woo', __( 'Checkout & templates', 'accessproof-woo' ), __( 'Checkout & templates', 'accessproof-woo' ), $cap, 'accessproof-woo-checkout', array( __CLASS__, 'render_checkout' ) );
		add_submenu_page( 'accessproof-woo', __( 'AccessProof settings', 'accessproof-woo' ), __( 'Settings', 'accessproof-woo' ), $cap, 'accessproof-woo-settings', array( __CLASS__, 'render_settings' ) );
	}

	private static function notice_text( $code ) {
		$notices = array(
			'settings_saved'    => array( 'success', __( 'Settings saved.', 'accessproof-woo' ) ),
			'license_valid'     => array( 'success', __( 'License validated and this site is registered for the AccessProof founding pilot. Monitoring and evidence packs are being onboarded for founding-pilot stores; we will contact you to activate them.', 'accessproof-woo' ) ),
			'license_valid_unregistered' => array( 'warning', __( 'License validated, but site registration did not complete just now, so founding-pilot onboarding is not finished yet. Press “Validate now” again later to retry registration. Free features are unaffected.', 'accessproof-woo' ) ),
			'license_invalid'   => array( 'error', __( 'That license key was not recognised for this store. Free features are unaffected.', 'accessproof-woo' ) ),
			'license_unreachable' => array( 'warning', __( 'The license service could not be reached, so your key has not been checked yet — this does not mean the key is wrong. Your key is saved and free features are unaffected; try “Validate now” later.', 'accessproof-woo' ) ),
			'license_not_configured' => array( 'warning', __( 'Your key is saved, but the AccessProof license service is not fully configured yet (founding-pilot onboarding), so the key could not be checked. This does not mean your key is wrong. Free features are unaffected; try “Validate now” later or contact hi@omnilert.tech.', 'accessproof-woo' ) ),
			'license_forbidden' => array( 'error', __( 'Only a site administrator can change or remove the AccessProof license key. No license change was saved.', 'accessproof-woo' ) ),
			'license_missing'   => array( 'warning', __( 'Enter a license key first, then validate.', 'accessproof-woo' ) ),
			'email_invalid'     => array( 'error', __( 'That contact email address is not valid, so settings were not saved. Fix the email and try again.', 'accessproof-woo' ) ),
			'audit_refreshed'   => array( 'success', __( 'Audit cache cleared. Results below were re-scanned just now.', 'accessproof-woo' ) ),
			'statement_failed'  => array( 'error', __( 'The draft statement page could not be created. Check your page permissions and try again.', 'accessproof-woo' ) ),
			'alts_none'         => array( 'warning', __( 'No alt text was written. Select at least one image with non-empty draft text.', 'accessproof-woo' ) ),
		);
		return isset( $notices[ $code ] ) ? $notices[ $code ] : null;
	}

	private static function page_header( $title ) {
		self::require_capability();
		echo '<div class="wrap apw-wrap">';
		echo '<h1>' . esc_html( $title ) . '</h1>';
		if ( ! self::woo_active() ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'WooCommerce is not active. Catalog checks still run on existing product data, but checkout checks need WooCommerce.', 'accessproof-woo' ) . '</p></div>';
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only notice code, allow-listed below.
		$code = isset( $_GET['apw_notice'] ) ? sanitize_key( wp_unslash( $_GET['apw_notice'] ) ) : '';
		if ( 'alts_updated' === $code ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only counts.
			$updated = isset( $_GET['apw_updated'] ) ? absint( wp_unslash( $_GET['apw_updated'] ) ) : 0;
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only counts.
			$skipped = isset( $_GET['apw_skipped'] ) ? absint( wp_unslash( $_GET['apw_skipped'] ) ) : 0;
			echo '<div class="notice notice-success is-dismissible"><p>' . sprintf(
				/* translators: 1: updated count, 2: skipped count. */
				esc_html__( 'Alt text / decorative marking written for %1$d image(s). %2$d skipped (empty draft, invalid image, or no permission to edit that attachment).', 'accessproof-woo' ),
				$updated,
				$skipped
			) . '</p></div>';
		} elseif ( '' !== $code ) {
			$notice = self::notice_text( $code );
			if ( $notice ) {
				echo '<div class="notice notice-' . esc_attr( $notice[0] ) . ' is-dismissible"><p>' . esc_html( $notice[1] ) . '</p></div>';
			}
		}
	}

	private static function page_footer() {
		echo '<p class="apw-footer">' . esc_html__( 'AccessProof reports what it detects in catalog data and page content, with coverage limits stated on each screen. It never certifies compliance. Continuous technical baseline monitoring. Not legal advice or a legal audit.', 'accessproof-woo' )
			. ' <a href="' . esc_url( ACCESSPROOF_WOO_HOME_URL ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'accessproof.omnilert.tech', 'accessproof-woo' ) . '</a></p>';
		echo '</div>';
	}

	private static function coverage_note( $audit, $return_page = 'accessproof-woo' ) {
		$status_label = in_array( 'draft', $audit['statuses'], true )
			? __( 'published, draft and private products', 'accessproof-woo' )
			: __( 'published products', 'accessproof-woo' );
		echo '<p class="description">' . sprintf(
			/* translators: 1: product count, 2: variations scanned, 3: variations with images, 4: status label. */
			esc_html__( 'Coverage: %1$d products and %2$d variations scanned (%3$d with images; %4$s; featured, gallery and variation images). Category counts are per unique image; one image used by several products is counted once. Theme templates, PDFs and third-party embeds are not covered.', 'accessproof-woo' ),
			(int) $audit['scanned_products'],
			(int) $audit['scanned_variations'],
			isset( $audit['variations_with_images'] ) ? (int) $audit['variations_with_images'] : (int) $audit['scanned_variations'],
			esc_html( $status_label )
		);
		if ( ! empty( $audit['truncated'] ) ) {
			echo ' <strong>' . esc_html__( 'Truncated: this catalog exceeds the 5,000-product / 5,000-variation per-run cap (variations counted with or without images), so results are partial and unscanned products may have more issues. Fix the highest-priority items, then refresh.', 'accessproof-woo' ) . '</strong>';
		}
		if ( ! empty( $audit['generated_at'] ) ) {
			echo ' ' . sprintf(
				/* translators: %s: date/time the audit was generated. */
				esc_html__( 'Audit generated %s%s; it refreshes automatically when products or images change.', 'accessproof-woo' ),
				esc_html( date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $audit['generated_at'] ) ),
				! empty( $audit['from_cache'] ) ? esc_html__( ' (cached)', 'accessproof-woo' ) : ''
			);
		}
		echo '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="apw-refresh-form">'
			. '<input type="hidden" name="action" value="accessproof_refresh_audit">'
			. '<input type="hidden" name="return_page" value="' . esc_attr( $return_page ) . '">';
		wp_nonce_field( 'accessproof_refresh_audit' );
		echo '<button type="submit" class="button">' . esc_html__( 'Refresh audit now', 'accessproof-woo' ) . '</button></form>';
	}

	/** Warning HTML when one attachment is shared by multiple products. */
	private static function shared_warning( $row ) {
		$product_count = isset( $row['product_ids'] ) ? count( $row['product_ids'] ) : 0;
		if ( $product_count <= 1 ) {
			return '';
		}
		return '<br><span class="apw-shared-warning">' . sprintf(
			/* translators: %d: number of products sharing this image. */
			esc_html__( 'Shared image: used by %d products. Alt text lives on the attachment, so approving writes it for every product using this image, and the draft is based on the first product listed. Check it fits all of them, or use separate image copies per product.', 'accessproof-woo' ),
			$product_count
		) . '</span>';
	}
	private static function issue_badges( $issues ) {
		$out = '';
		foreach ( $issues as $issue ) {
			$out .= '<span class="apw-badge apw-badge-' . esc_attr( $issue ) . '">' . esc_html( self::issue_label( $issue ) ) . '</span> ';
		}
		return $out;
	}

	private static function context_label( $row ) {
		$labels = array();
		foreach ( array_slice( $row['contexts'], 0, 3 ) as $ctx ) {
			$edit     = get_edit_post_link( $ctx['product_id'], 'raw' );
			$title    = '' !== $ctx['title'] ? $ctx['title'] : __( '(untitled product)', 'accessproof-woo' );
			$labels[] = ( $edit
				? '<a href="' . esc_url( $edit ) . '">' . esc_html( $title ) . '</a>'
				: esc_html( $title ) )
				. ' <span class="description">(' . esc_html( $ctx['role'] ) . ')</span>';
		}
		$total_uses = isset( $row['context_count'] ) ? (int) $row['context_count'] : count( $row['contexts'] );
		if ( $total_uses > 3 ) {
			/* translators: %d: number of additional uses of this image. */
			$labels[] = sprintf( esc_html__( '+%d more uses', 'accessproof-woo' ), $total_uses - 3 );
		}
		return implode( '<br>', $labels );
	}

	private static function pagination_links( $page_slug, $current, $total_pages ) {
		if ( $total_pages <= 1 ) {
			return;
		}
		echo '<div class="tablenav"><div class="tablenav-pages">';
		for ( $i = 1; $i <= $total_pages; $i++ ) {
			$url = add_query_arg(
				array(
					'page'      => $page_slug,
					'apw_paged' => $i,
				),
				admin_url( 'admin.php' )
			);
			if ( $i === $current ) {
				echo '<span class="tablenav-pages-navspan button disabled" aria-current="page">' . esc_html( (string) $i ) . '</span> ';
			} else {
				echo '<a class="button" href="' . esc_url( $url ) . '">' . esc_html( (string) $i ) . '</a> ';
			}
		}
		echo '</div></div>';
	}

	private static function current_page_number() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only pagination.
		return isset( $_GET['apw_paged'] ) ? max( 1, absint( wp_unslash( $_GET['apw_paged'] ) ) ) : 1;
	}

	public static function render_dashboard() {
		self::page_header( __( 'AccessProof — Catalog audit', 'accessproof-woo' ) );
		$audit     = self::audit_catalog();
		$counts    = $audit['counts'];
		$statement = self::check_statement();

		$cards = array(
			array( __( 'Unique product images', 'accessproof-woo' ), $counts['unique_images'], '' ),
			array( __( 'Missing alt text', 'accessproof-woo' ), $counts['missing'], 'missing' ),
			array( __( 'Filename-only alt', 'accessproof-woo' ), $counts['filename_only'], 'filename_only' ),
			array( __( 'Duplicated alt', 'accessproof-woo' ), $counts['duplicated'], 'duplicated' ),
			array( __( 'Alt repeats title', 'accessproof-woo' ), $counts['title_repeated'], 'title_repeated' ),
			array( __( 'Intentionally decorative (empty alt)', 'accessproof-woo' ), isset( $counts['decorative'] ) ? $counts['decorative'] : 0, '' ),
			array( __( 'Images with no detected issue', 'accessproof-woo' ), $counts['clean'], '' ),
		);
		echo '<div class="apw-cards">';
		foreach ( $cards as $card ) {
			echo '<div class="apw-card"><span class="apw-card-number">' . esc_html( number_format_i18n( $card[1] ) ) . '</span><span class="apw-card-label">' . esc_html( $card[0] ) . '</span></div>';
		}
		echo '</div>';

		self::coverage_note( $audit );
		if ( $counts['broken_refs'] > 0 ) {
			echo '<p class="description">' . sprintf(
				/* translators: %d: number of broken image references. */
				esc_html__( '%d product image references point to attachments that no longer exist and were skipped.', 'accessproof-woo' ),
				(int) $counts['broken_refs']
			) . '</p>';
		}

		echo '<h2>' . esc_html__( 'Accessibility statement', 'accessproof-woo' ) . '</h2>';
		if ( $statement['detected'] ) {
			echo '<p>' . esc_html__( 'Detected in published pages, menus or widgets:', 'accessproof-woo' ) . '</p><ul class="apw-evidence">';
			foreach ( $statement['evidence'] as $item ) {
				echo '<li><strong>' . esc_html( $item['source'] ) . ':</strong> ';
				echo $item['url']
					? '<a href="' . esc_url( $item['url'] ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $item['label'] ) . '</a>'
					: esc_html( $item['label'] );
				if ( $item['edit'] ) {
					echo ' (<a href="' . esc_url( $item['edit'] ) . '">' . esc_html__( 'edit', 'accessproof-woo' ) . '</a>)';
				}
				echo '</li>';
			}
			echo '</ul>';
		} else {
			echo '<p>' . esc_html__( 'Not detected in published pages, menus (including footer locations), template parts or widgets. Detection uses English terms only (“accessibility” / “accessibility statement”), so a statement published only under a non-English title or slug will be missed; a statement in a theme template, PDF or external page would also not be seen.', 'accessproof-woo' )
				. ' <a href="' . esc_url( admin_url( 'admin.php?page=accessproof-woo-statement' ) ) . '">' . esc_html__( 'Generate an honest draft from these findings', 'accessproof-woo' ) . '</a>.</p>';
		}

		echo '<h2>' . esc_html__( 'Prioritised fix list', 'accessproof-woo' ) . '</h2>';
		if ( empty( $audit['rows'] ) ) {
			echo '<p>' . esc_html__( 'No catalog alt-text issues detected in the scanned products. Keep it that way: new products are where baselines usually drift. Manual checks (keyboard, contrast, checkout errors) still apply — see Checkout & templates.', 'accessproof-woo' ) . '</p>';
		} else {
			echo '<p>' . sprintf(
				/* translators: %s: link to alt-text drafts screen. */
				esc_html__( 'Highest impact first: missing alt text, then filename-only, title-repeated and duplicated. Review and approve draft text on the %s screen — nothing is written without your approval.', 'accessproof-woo' ),
				'<a href="' . esc_url( admin_url( 'admin.php?page=accessproof-woo-drafts' ) ) . '">' . esc_html__( 'Alt-text drafts', 'accessproof-woo' ) . '</a>'
			) . '</p>';

			$per_page    = 50;
			$total_pages = (int) ceil( count( $audit['rows'] ) / $per_page );
			$current     = min( self::current_page_number(), max( 1, $total_pages ) );
			$rows        = array_slice( $audit['rows'], ( $current - 1 ) * $per_page, $per_page );

			echo '<table class="widefat striped apw-table"><thead><tr>';
			echo '<th scope="col">' . esc_html__( 'Image', 'accessproof-woo' ) . '</th>';
			echo '<th scope="col">' . esc_html__( 'Used by', 'accessproof-woo' ) . '</th>';
			echo '<th scope="col">' . esc_html__( 'Current alt text', 'accessproof-woo' ) . '</th>';
			echo '<th scope="col">' . esc_html__( 'Issues', 'accessproof-woo' ) . '</th>';
			echo '<th scope="col">' . esc_html__( 'Priority', 'accessproof-woo' ) . '</th>';
			echo '</tr></thead><tbody>';
			foreach ( $rows as $row ) {
				$priority_label = $row['priority'] >= 80
					? __( 'High', 'accessproof-woo' )
					: ( $row['priority'] >= 50 ? __( 'Medium', 'accessproof-woo' ) : __( 'Low', 'accessproof-woo' ) );
				echo '<tr>';
				echo '<td>' . wp_get_attachment_image( $row['attachment_id'], array( 48, 48 ), true, array( 'class' => 'apw-thumb' ) ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- core-generated img tag.
				echo '<td>' . self::context_label( $row ) . self::shared_warning( $row ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in helpers.
				echo '<td>' . ( '' === trim( $row['alt'] )
					? '<em>' . esc_html__( '(empty)', 'accessproof-woo' ) . '</em>'
					: esc_html( $row['alt'] ) ) . '</td>';
				echo '<td>' . self::issue_badges( $row['issues'] ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in issue_badges().
				echo '<td>' . esc_html( $priority_label ) . '</td>';
				echo '</tr>';
			}
			echo '</tbody></table>';
			self::pagination_links( 'accessproof-woo', $current, $total_pages );
		}
		self::page_footer();
	}

	public static function render_drafts() {
		self::page_header( __( 'AccessProof — Alt-text drafts', 'accessproof-woo' ) );
		$audit = self::audit_catalog();
		self::coverage_note( $audit, 'accessproof-woo-drafts' );
		echo '<p>' . esc_html__( 'Drafts are built from each product name, its attributes and categories. Edit any draft, tick the images you approve, then apply. Nothing is written to your media library until you approve it here. Good alt text describes the image for someone who cannot see it — check each draft against the actual photo. If an image is purely decorative and conveys no product information, tick Approve and “Decorative” for it instead of approving draft text: its alt stays intentionally empty and it stops counting as missing.', 'accessproof-woo' ) . '</p>';

		if ( empty( $audit['rows'] ) ) {
			echo '<p>' . esc_html__( 'No images need draft alt text right now.', 'accessproof-woo' ) . '</p>';
			self::page_footer();
			return;
		}

		$per_page    = 50;
		$total_pages = (int) ceil( count( $audit['rows'] ) / $per_page );
		$current     = min( self::current_page_number(), max( 1, $total_pages ) );
		$rows        = array_slice( $audit['rows'], ( $current - 1 ) * $per_page, $per_page );

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="apw-drafts-form">';
		echo '<input type="hidden" name="action" value="accessproof_approve_alts">';
		wp_nonce_field( 'accessproof_approve_alts' );
		echo '<table class="widefat striped apw-table"><thead><tr>';
		echo '<th scope="col"><label><input type="checkbox" class="apw-select-all"> ' . esc_html__( 'Approve', 'accessproof-woo' ) . '</label></th>';
		echo '<th scope="col">' . esc_html__( 'Image', 'accessproof-woo' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Used by / issues', 'accessproof-woo' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Draft alt text (editable)', 'accessproof-woo' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Single', 'accessproof-woo' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( $rows as $row ) {
			$id       = (int) $row['attachment_id'];
			$can_edit = current_user_can( 'edit_post', $id );
			echo '<tr>';
			echo '<td><label class="screen-reader-text" for="apw-select-' . esc_attr( (string) $id ) . '">' . esc_html__( 'Approve this draft', 'accessproof-woo' ) . '</label>'
				. '<input type="checkbox" id="apw-select-' . esc_attr( (string) $id ) . '" name="selected[]" value="' . esc_attr( (string) $id ) . '"' . disabled( ! $can_edit, true, false ) . '></td>';
			echo '<td>' . wp_get_attachment_image( $id, array( 64, 64 ), true, array( 'class' => 'apw-thumb' ) ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- core-generated img tag.
			echo '<td>' . self::context_label( $row ) . self::shared_warning( $row ) . '<br>' . self::issue_badges( $row['issues'] ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in helpers.
				. '<br><span class="description">' . esc_html__( 'Current:', 'accessproof-woo' ) . ' '
				. ( '' === trim( $row['alt'] ) ? esc_html__( '(empty)', 'accessproof-woo' ) : esc_html( $row['alt'] ) )
				. '</span>'
				. ( $can_edit ? '' : '<br><span class="description">' . esc_html__( 'You do not have permission to edit this attachment, so it cannot be approved here.', 'accessproof-woo' ) . '</span>' )
				. '</td>';
			echo '<td><label class="screen-reader-text" for="apw-draft-' . esc_attr( (string) $id ) . '">' . esc_html__( 'Draft alt text', 'accessproof-woo' ) . '</label>'
				. '<input type="text" class="large-text" id="apw-draft-' . esc_attr( (string) $id ) . '" name="alt_draft[' . esc_attr( (string) $id ) . ']" value="' . esc_attr( $row['suggestion'] ) . '" maxlength="250"' . disabled( ! $can_edit, true, false ) . '>'
				. '<p><label><input type="checkbox" name="decorative[' . esc_attr( (string) $id ) . ']" value="1"' . disabled( ! $can_edit, true, false ) . '> '
				. esc_html__( 'Decorative — empty alt is intentional (image conveys no product information)', 'accessproof-woo' ) . '</label></p></td>';
			echo '<td><button type="submit" class="button" name="approve_single" value="' . esc_attr( (string) $id ) . '"' . disabled( ! $can_edit, true, false ) . '>' . esc_html__( 'Approve', 'accessproof-woo' ) . '</button></td>';
			echo '</tr>';
		}
		echo '</tbody></table>';
		echo '<p><button type="submit" class="button button-primary apw-bulk-approve">' . esc_html__( 'Apply approved alt text', 'accessproof-woo' ) . '</button></p>';
		echo '</form>';
		self::pagination_links( 'accessproof-woo-drafts', $current, $total_pages );
		self::page_footer();
	}

	public static function render_statement() {
		self::page_header( __( 'AccessProof — Accessibility statement', 'accessproof-woo' ) );
		$statement = self::check_statement();
		$settings  = self::settings();
		$contact   = '' !== $settings['contact_email'] ? $settings['contact_email'] : get_option( 'admin_email' );

		if ( $statement['detected'] ) {
			echo '<p>' . esc_html__( 'An accessibility statement reference was detected:', 'accessproof-woo' ) . '</p><ul class="apw-evidence">';
			foreach ( $statement['evidence'] as $item ) {
				echo '<li><strong>' . esc_html( $item['source'] ) . ':</strong> ';
				echo $item['url']
					? '<a href="' . esc_url( $item['url'] ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $item['label'] ) . '</a>'
					: esc_html( $item['label'] );
				if ( $item['edit'] ) {
					echo ' (<a href="' . esc_url( $item['edit'] ) . '">' . esc_html__( 'edit', 'accessproof-woo' ) . '</a>)';
				}
				echo '</li>';
			}
			echo '</ul><p class="description">' . esc_html__( 'Detection only proves a page or link exists — not that its contents are accurate or current. Detection uses English terms only (“accessibility” / “accessibility statement”). Regenerate a draft below whenever findings change, and keep the published statement dated.', 'accessproof-woo' ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'No accessibility statement was detected in published pages, menus (including footer locations), template parts or widgets. Detection uses English terms only (“accessibility” / “accessibility statement”), so a statement published only under a non-English title or slug (for example Barrierefreiheit or accessibilité) will be missed. If one exists in a theme template, PDF or external page, this check also cannot see it — link it from your footer so customers (and auditors) can find it.', 'accessproof-woo' ) . '</p>';
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="apw-refresh-form">'
			. '<input type="hidden" name="action" value="accessproof_refresh_audit">'
			. '<input type="hidden" name="return_page" value="accessproof-woo-statement">';
		wp_nonce_field( 'accessproof_refresh_audit' );
		echo '<button type="submit" class="button">' . esc_html__( 'Re-check statement & refresh audit', 'accessproof-woo' ) . '</button></form>';

		echo '<h2>' . esc_html__( 'Generate an honest draft', 'accessproof-woo' ) . '</h2>';
		echo '<p>' . esc_html__( 'The draft is built from your actual catalog findings, lists known limitations and manual-review items, and never claims compliance. It is saved as a draft page only — it is not publish-ready. The draft starts with a red checklist and [bracketed placeholders] that must be replaced and the checklist deleted before you publish and link it from your footer.', 'accessproof-woo' ) . '</p>';
		if ( ! current_user_can( 'edit_pages' ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'You can preview the draft below, but creating the draft page needs the edit_pages capability. Ask an editor or administrator to create it.', 'accessproof-woo' ) . '</p></div>';
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="accessproof_create_statement">';
		wp_nonce_field( 'accessproof_create_statement' );
		echo '<table class="form-table" role="presentation"><tbody>';
		echo '<tr><th scope="row"><label for="apw-store-name">' . esc_html__( 'Store name', 'accessproof-woo' ) . '</label></th>'
			. '<td><input type="text" class="regular-text" id="apw-store-name" name="store_name" value="' . esc_attr( get_bloginfo( 'name' ) ) . '"></td></tr>';
		echo '<tr><th scope="row"><label for="apw-contact-email">' . esc_html__( 'Accessibility contact email', 'accessproof-woo' ) . '</label></th>'
			. '<td><input type="email" class="regular-text" id="apw-contact-email" name="contact_email" value="' . esc_attr( $contact ) . '">'
			. '<p class="description">' . esc_html__( 'A monitored inbox customers can use to report barriers.', 'accessproof-woo' ) . '</p></td></tr>';
		echo '<tr><th scope="row"><label for="apw-response-days">' . esc_html__( 'Reply aim (working days)', 'accessproof-woo' ) . '</label></th>'
			. '<td><input type="number" min="1" max="30" id="apw-response-days" name="response_days" value="5"></td></tr>';
		echo '<tr><th scope="row"><label for="apw-limitations">' . esc_html__( 'Extra known limitations', 'accessproof-woo' ) . '</label></th>'
			. '<td><textarea class="large-text" rows="4" id="apw-limitations" name="extra_limitations" placeholder="' . esc_attr__( 'One per line, e.g. Size-guide PDFs are not yet tagged for screen readers.', 'accessproof-woo' ) . '"></textarea>'
			. '<p class="description">' . esc_html__( 'Added to the limitations detected automatically. Honesty here is the point of the statement.', 'accessproof-woo' ) . '</p></td></tr>';
		echo '</tbody></table>';
		echo '<p><button type="submit" class="button button-primary"' . disabled( ! current_user_can( 'edit_pages' ), true, false ) . '>' . esc_html__( 'Save draft statement page (draft only — not publish-ready)', 'accessproof-woo' ) . '</button></p>';
		echo '</form>';

		echo '<h2>' . esc_html__( 'Preview (with the defaults above)', 'accessproof-woo' ) . '</h2>';
		echo '<div class="notice notice-warning"><p>' . esc_html__( 'Preview only: the red checklist and [bracketed placeholders] below must be completed and removed before publishing. Do not publish the draft as-is.', 'accessproof-woo' ) . '</p></div>';
		$preview = self::build_statement_html( get_bloginfo( 'name' ), $contact, 5, '' );
		echo '<div class="apw-preview">' . wp_kses_post( $preview ) . '</div>';
		self::page_footer();
	}

	public static function render_checkout() {
		self::page_header( __( 'AccessProof — Checkout & templates', 'accessproof-woo' ) );
		echo '<p>' . esc_html__( 'These basics are checked through WordPress and WooCommerce APIs only — no theme surgery and no page fetching. Anything that depends on rendered output is marked “Manual review” rather than guessed.', 'accessproof-woo' ) . '</p>';

		$labels = array(
			'detected'     => __( 'Detected', 'accessproof-woo' ),
			'not_detected' => __( 'Not detected', 'accessproof-woo' ),
			'issue'        => __( 'Issue found', 'accessproof-woo' ),
			'manual'       => __( 'Manual review', 'accessproof-woo' ),
		);
		echo '<table class="widefat striped apw-table"><thead><tr>';
		echo '<th scope="col">' . esc_html__( 'Check', 'accessproof-woo' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Result', 'accessproof-woo' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Detail & coverage', 'accessproof-woo' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( self::checkout_checks() as $row ) {
			echo '<tr><td><strong>' . esc_html( $row['check'] ) . '</strong></td>';
			echo '<td><span class="apw-badge apw-result-' . esc_attr( $row['result'] ) . '">' . esc_html( $labels[ $row['result'] ] ) . '</span></td>';
			echo '<td>' . esc_html( $row['detail'] ) . '</td></tr>';
		}
		echo '</tbody></table>';
		self::page_footer();
	}

	public static function render_settings() {
		self::page_header( __( 'AccessProof — Settings', 'accessproof-woo' ) );
		$settings = self::settings();
		$license  = get_option( ACCESSPROOF_WOO_LICENSE_OPTION, array() );
		$has_key  = '' !== (string) $settings['license_key'];
		$masked   = $has_key ? '••••' . substr( (string) $settings['license_key'], -4 ) : '';
		$is_admin = current_user_can( 'manage_options' );

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="accessproof_save_settings">';
		wp_nonce_field( 'accessproof_save_settings' );
		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row"><label for="apw-include-drafts">' . esc_html__( 'Catalog scope', 'accessproof-woo' ) . '</label></th><td>'
			. '<label><input type="checkbox" id="apw-include-drafts" name="include_drafts" value="1"' . checked( ! empty( $settings['include_drafts'] ), true, false ) . '> '
			. esc_html__( 'Also audit draft and private products (default: published only)', 'accessproof-woo' ) . '</label></td></tr>';

		echo '<tr><th scope="row"><label for="apw-settings-contact">' . esc_html__( 'Accessibility contact email', 'accessproof-woo' ) . '</label></th><td>'
			. '<input type="email" class="regular-text" id="apw-settings-contact" name="contact_email" value="' . esc_attr( $settings['contact_email'] ) . '">'
			. '<p class="description">' . esc_html__( 'Default contact used in generated statements. Leave blank to use the site admin email.', 'accessproof-woo' ) . '</p></td></tr>';

		echo '<tr><th scope="row"><label for="apw-license-key">' . esc_html__( 'License key (optional paid founding pilot)', 'accessproof-woo' ) . '</label></th><td>'
			. '<input type="password" class="regular-text" id="apw-license-key" name="license_key" value="" autocomplete="off" placeholder="'
			. esc_attr( $has_key ? $masked . ' ' . __( '(saved — enter a new key to replace)', 'accessproof-woo' ) : __( 'Paste your AccessProof license key', 'accessproof-woo' ) ) . '"'
			. disabled( ! $is_admin, true, false ) . '>';
		if ( ! $is_admin ) {
			echo '<p class="description">' . esc_html__( 'Only a site administrator can add, replace, remove or validate the license key. Shop managers can still run audits and approve alt text for attachments they can edit.', 'accessproof-woo' ) . '</p>';
		}
		if ( $has_key ) {
			echo '<p><label><input type="checkbox" name="clear_license_key" value="1"' . disabled( ! $is_admin, true, false ) . '> ' . esc_html__( 'Remove saved license key', 'accessproof-woo' ) . '</label></p>';
			if ( is_array( $license ) && ! empty( $license['status'] ) ) {
				$checked = ! empty( $license['checked_at'] )
					? date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $license['checked_at'] )
					: '';
				$status_labels = array(
					'valid'          => __( 'valid', 'accessproof-woo' ),
					'invalid'        => __( 'not recognised', 'accessproof-woo' ),
					'unreachable'    => __( 'not checked — service unreachable (key may still be valid)', 'accessproof-woo' ),
					'not_configured' => __( 'not checked — license service not fully configured yet (key may still be valid)', 'accessproof-woo' ),
				);
				$status_label  = isset( $status_labels[ $license['status'] ] ) ? $status_labels[ $license['status'] ] : $license['status'];
				echo '<p class="description">' . sprintf(
					/* translators: 1: license status, 2: plan, 3: registration state, 4: date/time. */
					esc_html__( 'Last validation: %1$s%2$s%3$s (%4$s).', 'accessproof-woo' ),
					esc_html( $status_label ),
					! empty( $license['plan'] ) ? ' — ' . esc_html( $license['plan'] ) : '',
					! empty( $license['registered'] ) ? esc_html__( ' — site registered for founding pilot', 'accessproof-woo' ) : '',
					esc_html( $checked )
				) . '</p>';
			}
		}
		echo '<p class="description">' . sprintf(
			/* translators: %s: AccessProof website link. */
			esc_html__( 'The free plugin is complete on its own. An optional paid AccessProof subscription (%s) is currently a founding pilot: monitoring (weekly re-scans and drift alerts) and dated evidence packs are being onboarded store by store for founding-pilot customers and are not yet a fully automated, self-serve service. Do not subscribe expecting instant automated monitoring — founding-pilot activation is arranged with you after registration. Store $29/mo, Agency $79/mo for 5 stores.', 'accessproof-woo' ),
			'<a href="' . esc_url( ACCESSPROOF_WOO_HOME_URL ) . '" target="_blank" rel="noopener noreferrer">accessproof.omnilert.tech</a>'
		) . '</p>';
		echo '<p class="description">' . sprintf(
			/* translators: 1: terms link, 2: privacy link. */
			esc_html__( 'External-service disclosure: when an administrator saves a new license key or presses “Validate now”, this plugin sends only the license key and this site’s home URL to accessproof.omnilert.tech (license validation, and site registration after a valid license). No catalog, customer or order data is sent by this plugin, there is no tracking, and no other external calls are made. The free web grader on the website is separate and this plugin sends it nothing. Founding-pilot monitoring, once activated for your store, separately fetches your public store pages from our servers. Terms: %1$s · Privacy: %2$s', 'accessproof-woo' ),
			'<a href="https://accessproof.omnilert.tech/terms" target="_blank" rel="noopener noreferrer">accessproof.omnilert.tech/terms</a>',
			'<a href="https://accessproof.omnilert.tech/privacy" target="_blank" rel="noopener noreferrer">accessproof.omnilert.tech/privacy</a>'
		) . '</p>';
		echo '</td></tr>';
		echo '</tbody></table>';
		echo '<p><button type="submit" class="button button-primary">' . esc_html__( 'Save settings', 'accessproof-woo' ) . '</button></p>';
		echo '</form>';

		if ( $has_key && $is_admin ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="accessproof_validate_license">';
			wp_nonce_field( 'accessproof_validate_license' );
			echo '<p><button type="submit" class="button">' . esc_html__( 'Validate license now', 'accessproof-woo' ) . '</button></p>';
			echo '</form>';
		}
		self::page_footer();
	}
}

register_activation_hook( __FILE__, array( 'AccessProof_Woo', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'AccessProof_Woo', 'deactivate' ) );
AccessProof_Woo::init();
