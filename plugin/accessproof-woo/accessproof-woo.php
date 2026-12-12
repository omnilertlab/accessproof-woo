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
 * Text Domain:       accessproof-for-woocommerce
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
define( 'ACCESSPROOF_WOO_SCAN_NOW_URL', 'https://accessproof.omnilert.tech/api/site/scan-now' );
define( 'ACCESSPROOF_WOO_STATUS_URL', 'https://accessproof.omnilert.tech/api/site/status' );
define( 'ACCESSPROOF_WOO_AUDIT_TRANSIENT', 'accessproof_woo_audit_cache' );
define( 'ACCESSPROOF_WOO_STATEMENT_TRANSIENT', 'accessproof_woo_statement_cache' );
define( 'ACCESSPROOF_WOO_STATUS_TRANSIENT', 'accessproof_woo_site_status' );
define( 'ACCESSPROOF_WOO_HOME_URL', 'https://accessproof.omnilert.tech' );

/**
 * Main plugin class. All checks run locally against WordPress and
 * WooCommerce APIs. The only outbound requests this plugin ever makes
 * are for the optional paid founding-pilot monitoring service: license
 * validation and (after a valid license, only when this site is not
 * already registered) site registration when an administrator enters a
 * key or presses "Validate now", an on-demand scan when an
 * administrator presses "Run scan now", an explicit evidence-link
 * rotation, and a site-status check (cached 6 hours) for drift notices
 * once a site is registered. See readme "External Services".
 */
final class AccessProof_Woo {

	/** @var array|null Per-request audit cache. */
	private static $audit_cache = null;

	/** @var array|null Per-request statement-check cache. */
	private static $statement_cache = null;

	/** @var array Per-request product-context cache (avoids N+1 lookups). */
	private static $context_cache = array();

	public static function init() {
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
		add_action( 'admin_post_accessproof_rotate_evidence', array( __CLASS__, 'handle_rotate_evidence' ) );
		add_action( 'admin_post_accessproof_scan_now', array( __CLASS__, 'handle_scan_now' ) );
		add_action( 'admin_notices', array( __CLASS__, 'drift_admin_notice' ) );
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
			wp_die( esc_html__( 'You do not have permission to do this.', 'accessproof-for-woocommerce' ) );
		}
	}

	private static function require_manage_options() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Only a site administrator can change the AccessProof license key.', 'accessproof-for-woocommerce' ) );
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
		$links[] = '<a href="' . esc_url( $url ) . '">' . esc_html__( 'Run audit', 'accessproof-for-woocommerce' ) . '</a>';
		return $links;
	}

	public static function enqueue_assets( $hook_suffix ) {
		if ( false === strpos( (string) $hook_suffix, 'accessproof-for-woocommerce' ) ) {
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
				'selectOne' => __( 'Tick at least one image to approve its draft alt text or mark it decorative.', 'accessproof-for-woocommerce' ),
				/* translators: %d: number of selected images. */
				'confirm'   => __( 'Write the approved alt text (or decorative marking) for %d image(s)? Existing alt text on those images will be replaced.', 'accessproof-for-woocommerce' ),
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
					'product_count' => 0,
					'issues'        => array(),
					'priority'      => 0,
					'suggestion'    => '',
				);
			}
			$images[ $attachment_id ]['context_count']++;
			if ( ! empty( $context['product_id'] ) ) {
				$pid = (int) $context['product_id'];
				if ( ! isset( $images[ $attachment_id ]['product_ids'][ $pid ] ) ) {
					// Exact distinct-product count, but only a bounded
					// sample of IDs is retained: one image shared by
					// thousands of products must not bloat the row or
					// the transient. product_count stays exact; once
					// the sample is full we can no longer tell a repeat
					// of an unsampled product from a new one, so the
					// count is then a lower bound and is labelled as
					// such wherever it is shown (see shared_warning()).
					if ( count( $images[ $attachment_id ]['product_ids'] ) < 10 ) {
						$images[ $attachment_id ]['product_ids'][ $pid ] = true;
						$images[ $attachment_id ]['product_count']++;
					} else {
						$images[ $attachment_id ]['product_count_capped'] = true;
					}
				}
			}
			// Cap stored contexts so a widely shared image cannot bloat
			// memory/the transient; context_count stays exact.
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
					$ctx['role']        = __( 'Featured image', 'accessproof-for-woocommerce' );
					$ctx['position']    = 0;
					$ctx['view_number'] = 1;
					$add_usage( $featured, $ctx );
				}

				$gallery = get_post_meta( $product_id, '_product_image_gallery', true );
				$gallery = array_filter( array_map( 'intval', explode( ',', (string) $gallery ) ) );
				$pos     = 1;
				foreach ( $gallery as $attachment_id ) {
					$ctx                = $context_base;
					$ctx['role']        = __( 'Gallery image', 'accessproof-for-woocommerce' );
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
				$ctx['role']         = __( 'Variation image', 'accessproof-for-woocommerce' );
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
		// Materialisation note: issue rows are built in memory, then
		// paginated 50/page at render. Peak size is bounded by the
		// 5,000-product / 5,000-variation scan caps, the 10-context and
		// 10-product-ID per-row caps, and the 6h transient (which bounds
		// how often this runs, not peak memory). Release the full image
		// map and duplicate-alt groups before caching the rows.
		unset( $images, $alt_groups );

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
			$title = __( 'Product image', 'accessproof-for-woocommerce' );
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
			$parts[] = sprintf( __( 'view %d', 'accessproof-for-woocommerce' ), $view );
		}

		$suggestion = implode( ' – ', $parts );
		if ( self::normalize( $suggestion ) === $title_norm ) {
			// Draft-only differentiator; the merchant is told to check
			// every draft against the actual photo before approving.
			$suggestion .= ' – ' . __( 'shown in the online store', 'accessproof-for-woocommerce' );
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
			'missing'        => __( 'Missing alt text', 'accessproof-for-woocommerce' ),
			'filename_only'  => __( 'Filename-only alt text', 'accessproof-for-woocommerce' ),
			'duplicated'     => __( 'Duplicated alt text', 'accessproof-for-woocommerce' ),
			'title_repeated' => __( 'Alt repeats product title', 'accessproof-for-woocommerce' ),
			'too_long'       => __( 'Alt over 200 characters', 'accessproof-for-woocommerce' ),
		);
		return isset( $labels[ $issue ] ) ? $labels[ $issue ] : $issue;
	}

	/* -----------------------------------------------------------------
	 * Accessibility statement check + generator
	 * ----------------------------------------------------------------- */

	/**
	 * Look for an accessibility statement in published pages, navigation
	 * menus (including footer locations), FSE template parts and
	 * text/block widgets.
	 *
	 * Evidence is tiered to avoid false positives: a page, menu item or
	 * widget that merely mentions "accessibility" (a blog-style
	 * "Accessibility tips" page, a menu link to /accessibility-guide)
	 * is a *possible* reference, not a detected statement. "Detected"
	 * requires a strong match: a known statement slug, a title/label
	 * naming an accessibility statement/policy, a link to a statement
	 * slug, or an accessibility-titled page whose content names the
	 * statement. Possible matches are returned separately and shown to
	 * the merchant as "check this", never counted as detected.
	 *
	 * Pages are found with a targeted title/slug query plus common
	 * statement slugs, so stores with far more than 200 pages are
	 * covered without a LIKE scan over every page's post_content (the
	 * content of candidate pages only is inspected). A statement page
	 * with an unrelated title and slug is therefore missed unless a
	 * menu/widget links to it — that limit is shown to the merchant.
	 * Detection terms are English only ("accessibility" /
	 * "accessibility statement"): a statement published only under a
	 * non-English title/slug (e.g. Barrierefreiheit, accessibilité)
	 * will be missed, and that limit is shown to the merchant.
	 * "Not detected" means no strong match in those places — a
	 * statement could still exist in a theme template, PDF or external
	 * page, which this check cannot see.
	 * Results are transient-cached for 6 hours (see invalidate_caches).
	 *
	 * @return array{detected:bool,evidence:array,possible:array}
	 *               evidence = strong matches, possible = weak mentions.
	 */
	public static function check_statement() {
		if ( null !== self::$statement_cache ) {
			return self::$statement_cache;
		}
		$cached = get_transient( ACCESSPROOF_WOO_STATEMENT_TRANSIENT );
		if ( is_array( $cached ) && isset( $cached['detected'], $cached['evidence'], $cached['possible'] ) ) {
			self::$statement_cache = $cached;
			return self::$statement_cache;
		}
		$evidence = array();
		$possible = array();
		$seen     = array();
		$known_slugs = array( 'accessibility', 'accessibility-statement', 'accessibility-policy', 'accessibility-information', 'statement-of-accessibility' );

		// Strong title/label: names a statement/policy, or is exactly
		// "Accessibility". Anything else mentioning accessibility is weak.
		$strong_label = static function ( $label ) {
			$norm = self::normalize( $label );
			return 'accessibility' === $norm
				|| false !== strpos( $norm, 'accessibility statement' )
				|| false !== strpos( $norm, 'statement of accessibility' )
				|| false !== strpos( $norm, 'accessibility policy' );
		};
		// Strong URL: path ends in a known statement slug.
		$strong_url = static function ( $url ) use ( $known_slugs ) {
			$path = (string) wp_parse_url( (string) $url, PHP_URL_PATH );
			$slug = basename( untrailingslashit( $path ) );
			return in_array( strtolower( $slug ), $known_slugs, true );
		};

		// Published pages via targeted title/slug query (not "first 200
		// pages", and no post_content LIKE over the whole posts table).
		global $wpdb;
		$like_accessibility = '%' . $wpdb->esc_like( 'accessibility' ) . '%';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- targeted lookup; no WP_Query equivalent for title/slug LIKE.
		$page_ids = $wpdb->get_col(
			$wpdb->prepare(
				"SELECT ID FROM {$wpdb->posts}
				WHERE post_type = 'page' AND post_status = 'publish'
				AND ( post_title LIKE %s OR post_name LIKE %s )
				ORDER BY ID ASC LIMIT 50",
				$like_accessibility,
				$like_accessibility
			)
		);
		$page_ids = is_array( $page_ids ) ? array_map( 'intval', $page_ids ) : array();
		// Common statement slugs, in case titles use other words.
		foreach ( $known_slugs as $slug ) {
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
			if ( isset( $seen[ 'page:' . $page_id ] ) ) {
				continue;
			}
			$title   = get_the_title( $page_id );
			$slug    = (string) get_post_field( 'post_name', $page_id );
			$content = (string) get_post_field( 'post_content', $page_id );
			$mentions = false !== stripos( $title, 'accessibility' )
				|| false !== stripos( $slug, 'accessibility' );
			$content_names_statement = false !== stripos( $content, 'accessibility statement' )
				|| false !== stripos( $content, 'accessibility-statement' )
				|| false !== stripos( $content, 'statement of accessibility' );
			$strong = in_array( strtolower( $slug ), $known_slugs, true )
				|| $strong_label( $title )
				|| $strong_label( str_replace( '-', ' ', $slug ) )
				|| ( $mentions && $content_names_statement );
			if ( ! $strong && ! $mentions ) {
				continue;
			}
			$seen[ 'page:' . $page_id ] = true;
			$item = array(
				'source'   => __( 'Published page', 'accessproof-for-woocommerce' ),
				'label'    => $title,
				'url'      => get_permalink( $page_id ),
				'edit'     => get_edit_post_link( $page_id, 'raw' ),
				'strength' => $strong ? 'strong' : 'possible',
			);
			if ( $strong ) {
				$evidence[] = $item;
			} else {
				$possible[] = $item;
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
					$mentions = false !== stripos( $title, 'accessibility' )
						|| false !== stripos( $url, 'accessibility' );
					if ( ! $mentions ) {
						continue;
					}
					$strong = $strong_label( $title ) || $strong_url( $url );
					$entry  = array(
						'source'   => in_array( (int) $menu->term_id, $footer_menu_ids, true )
							? __( 'Footer menu link', 'accessproof-for-woocommerce' )
							: __( 'Menu link', 'accessproof-for-woocommerce' ),
						'label'    => '' !== $title ? $title : $url,
						'url'      => $url,
						'edit'     => admin_url( 'nav-menus.php?action=edit&menu=' . (int) $menu->term_id ),
						'strength' => $strong ? 'strong' : 'possible',
					);
					if ( $strong ) {
						$evidence[] = $entry;
					} else {
						$possible[] = $entry;
					}
				}
			}
		}

		// Text / block / custom-HTML widgets (often where footer links
		// live). A link to a statement slug is strong; the phrase alone
		// is only a possible reference.
		foreach ( array( 'widget_block', 'widget_text', 'widget_custom_html' ) as $option ) {
			$value = get_option( $option );
			if ( empty( $value ) ) {
				continue;
			}
			$flat = is_string( $value ) ? $value : (string) wp_json_encode( $value );
			$links_statement = (bool) preg_match( '#href\s*=\s*["\'][^"\']*/(?:accessibility|accessibility-statement|accessibility-policy|accessibility-information|statement-of-accessibility)/?["\'?#]#i', $flat );
			$mentions_phrase = false !== stripos( $flat, 'accessibility statement' )
				|| false !== stripos( $flat, 'accessibility-statement' );
			if ( ! $links_statement && ! $mentions_phrase ) {
				continue;
			}
			$entry = array(
				'source'   => __( 'Widget content', 'accessproof-for-woocommerce' ),
				'label'    => $links_statement
					? __( 'Link to an accessibility statement slug in a widget', 'accessproof-for-woocommerce' )
					: __( 'Accessibility statement mentioned in a widget', 'accessproof-for-woocommerce' ),
				'url'      => '',
				'edit'     => admin_url( 'widgets.php' ),
				'strength' => $links_statement ? 'strong' : 'possible',
			);
			if ( $links_statement ) {
				$evidence[] = $entry;
			} else {
				$possible[] = $entry;
			}
			break;
		}

		// FSE template parts (footer/header parts often hold the link).
		// Template parts are a small post type, so the content LIKE here
		// is bounded; strength still requires an actual statement link.
		$like_statement      = '%' . $wpdb->esc_like( 'accessibility statement' ) . '%';
		$like_statement_slug = '%' . $wpdb->esc_like( 'accessibility-statement' ) . '%';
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
			$links_statement = false;
			foreach ( $part_ids as $part_id ) {
				$part_content = (string) get_post_field( 'post_content', (int) $part_id );
				if ( preg_match( '#href\s*=\s*["\'][^"\']*/(?:accessibility|accessibility-statement|accessibility-policy|accessibility-information|statement-of-accessibility)/?["\'?#]#i', $part_content )
					|| ( false !== stripos( $part_content, '"url":"' ) && false !== stripos( $part_content, 'accessibility-statement' ) ) ) {
					$links_statement = true;
					break;
				}
			}
			$entry = array(
				'source'   => __( 'Template part (footer/header)', 'accessproof-for-woocommerce' ),
				'label'    => $links_statement
					? __( 'Link to an accessibility statement slug in a template part', 'accessproof-for-woocommerce' )
					: __( 'Accessibility statement mentioned in a template part', 'accessproof-for-woocommerce' ),
				'url'      => '',
				'edit'     => admin_url( 'site-editor.php' ),
				'strength' => $links_statement ? 'strong' : 'possible',
			);
			if ( $links_statement ) {
				$evidence[] = $entry;
			} else {
				$possible[] = $entry;
			}
		}

		self::$statement_cache = array(
			'detected' => ! empty( $evidence ),
			'evidence' => $evidence,
			'possible' => $possible,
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
				_n( '%d product image currently has no alternative text, so screen-reader users may miss product information conveyed by that image. We are working through a prioritised fix list.', '%d product images currently have no alternative text, so screen-reader users may miss product information conveyed by those images. We are working through a prioritised fix list.', $counts['missing'], 'accessproof-for-woocommerce' ),
				$counts['missing']
			);
		}
		if ( $counts['filename_only'] > 0 ) {
			$limitations[] = sprintf(
				/* translators: %d: number of images. */
				_n( '%d product image uses a file name instead of descriptive alternative text.', '%d product images use file names instead of descriptive alternative text.', $counts['filename_only'], 'accessproof-for-woocommerce' ),
				$counts['filename_only']
			);
		}
		if ( $counts['duplicated'] > 0 ) {
			$limitations[] = sprintf(
				/* translators: %d: number of images. */
				_n( '%d product image shares identical alternative text with other images, which can make products hard to tell apart with a screen reader.', '%d product images share identical alternative text with other images, which can make products hard to tell apart with a screen reader.', $counts['duplicated'], 'accessproof-for-woocommerce' ),
				$counts['duplicated']
			);
		}
		if ( $counts['title_repeated'] > 0 ) {
			$limitations[] = sprintf(
				/* translators: %d: number of images. */
				_n( '%d product image repeats the product title as alternative text instead of describing the image.', '%d product images repeat the product title as alternative text instead of describing the image.', $counts['title_repeated'], 'accessproof-for-woocommerce' ),
				$counts['title_repeated']
			);
		}
		if ( ! empty( $counts['too_long'] ) ) {
			$limitations[] = sprintf(
				/* translators: %d: number of images. */
				_n( '%d product image has alternative text over 200 characters, which can be cumbersome with a screen reader.', '%d product images have alternative text over 200 characters, which can be cumbersome with a screen reader.', $counts['too_long'], 'accessproof-for-woocommerce' ),
				$counts['too_long']
			);
		}
		if ( ! empty( $counts['broken_refs'] ) ) {
			$limitations[] = sprintf(
				/* translators: %d: number of broken image references. */
				_n( '%d product image reference points to an attachment that no longer exists.', '%d product image references point to attachments that no longer exist.', $counts['broken_refs'], 'accessproof-for-woocommerce' ),
				$counts['broken_refs']
			);
		}
		if ( ! empty( $audit['truncated'] ) ) {
			$limitations[] = __( 'Our catalog is larger than the automated check covers in one run, so the counts in this statement are partial and more issues may exist in the unscanned part of the catalog.', 'accessproof-for-woocommerce' );
		}
		if ( empty( $limitations ) ) {
			$limitations[] = __( 'No catalog image alt-text issues were detected in our most recent automated check. Automated checks cannot cover everything, so the manual-review items below still apply.', 'accessproof-for-woocommerce' );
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
			__( 'Keyboard-only navigation, visible focus and focus order across the shop, product pages, cart and checkout.', 'accessproof-for-woocommerce' ),
			__( 'Colour contrast of text, buttons, prices, sale badges and form errors in our theme.', 'accessproof-for-woocommerce' ),
			__( 'Checkout form labels, instructions and error messages with a screen reader, including payment fields provided by third parties.', 'accessproof-for-woocommerce' ),
			__( 'Heading order and landmark structure produced by our theme and page builder.', 'accessproof-for-woocommerce' ),
			__( 'Icon-only buttons and controls (cart, search, filters, gallery) having accessible names.', 'accessproof-for-woocommerce' ),
			__( 'PDFs, documents and embedded third-party content (maps, videos, reviews, chat widgets).', 'accessproof-for-woocommerce' ),
			__( 'Zoom to 200% and reflow on small screens without loss of content or function.', 'accessproof-for-woocommerce' ),
		);

		// Bracketed placeholders must never publish unnoticed: they are
		// listed in a visible draft checklist at the top of the draft
		// and wrapped in <strong> where they occur.
		$placeholders = array();
		if ( '' === $contact_email ) {
			$placeholders[] = __( '[Add a monitored accessibility contact email before publishing.]', 'accessproof-for-woocommerce' );
		}
		$placeholders[] = __( '[Add the relevant national enforcement body and link for your market before publishing.]', 'accessproof-for-woocommerce' );

		$out   = array();
		$out[] = '<div class="accessproof-draft-checklist" style="border:2px solid #b32d2e;padding:12px 16px;margin-bottom:16px;">'
			. '<p><strong>' . esc_html__( 'DRAFT — DO NOT PUBLISH YET. This statement was generated as a draft only and is not publish-ready until every item below is completed and this box is deleted:', 'accessproof-for-woocommerce' ) . '</strong></p><ul>'
			. '<li>' . esc_html__( 'Replace every [bracketed placeholder] with your real details.', 'accessproof-for-woocommerce' ) . '</li>'
			. '<li>' . esc_html__( 'Check the known-limitations list against your store and add anything the automated check cannot see.', 'accessproof-for-woocommerce' ) . '</li>'
			. '<li>' . esc_html__( 'Confirm the contact email is monitored and the reply aim is realistic.', 'accessproof-for-woocommerce' ) . '</li>'
			. '<li>' . esc_html__( 'Delete this checklist box, then publish and link the statement from your footer.', 'accessproof-for-woocommerce' ) . '</li>'
			. '</ul></div>';
		$out[] = '<p>' . sprintf(
			/* translators: 1: store name, 2: date. */
			esc_html__( 'This accessibility statement applies to %1$s. It was prepared on %2$s from an automated check of our product catalog and site content, plus the manual-review items listed below. It describes what we have detected and what we are still working on; it is not a claim of full compliance with any standard or law.', 'accessproof-for-woocommerce' ),
			esc_html( $store_name ),
			esc_html( $today )
		) . '</p>';

		$out[] = '<h2>' . esc_html__( 'Our commitment', 'accessproof-for-woocommerce' ) . '</h2>';
		$out[] = '<p>' . esc_html__( 'We want everyone to be able to browse, choose and buy from our store. We aim to align our store with the Web Content Accessibility Guidelines (WCAG) 2.2 at level AA, and we aim to re-check our catalog as products change. Where we fall short, we say so below.', 'accessproof-for-woocommerce' ) . '</p>';

		$out[] = '<h2>' . esc_html__( 'Known limitations', 'accessproof-for-woocommerce' ) . '</h2>';
		$out[] = '<ul>';
		foreach ( $limitations as $item ) {
			$out[] = '<li>' . esc_html( $item ) . '</li>';
		}
		$out[] = '</ul>';

		$out[] = '<h2>' . esc_html__( 'Still to be reviewed manually', 'accessproof-for-woocommerce' ) . '</h2>';
		$out[] = '<p>' . esc_html__( 'Automated checks cannot judge the following, so we review them by hand and update this statement as we go:', 'accessproof-for-woocommerce' ) . '</p>';
		$out[] = '<ul>';
		foreach ( $manual as $item ) {
			$out[] = '<li>' . esc_html( $item ) . '</li>';
		}
		$out[] = '</ul>';

		$out[] = '<h2>' . esc_html__( 'Feedback and contact', 'accessproof-for-woocommerce' ) . '</h2>';
		if ( '' !== $contact_email ) {
			$out[] = '<p>' . sprintf(
				/* translators: 1: email address (linked), 2: number of working days. */
				esc_html__( 'If you find a barrier on this store, or need product information in another format, email %1$s. We aim to reply within %2$d working days.', 'accessproof-for-woocommerce' ),
				'<a href="mailto:' . esc_attr( $contact_email ) . '">' . esc_html( $contact_email ) . '</a>',
				(int) $response_days
			) . '</p>';
		} else {
			$out[] = '<p>' . esc_html__( 'If you find a barrier on this store, or need product information in another format, please contact us using the details on our contact page.', 'accessproof-for-woocommerce' )
				. ' <strong>' . esc_html__( '[Add a monitored accessibility contact email before publishing.]', 'accessproof-for-woocommerce' ) . '</strong></p>';
		}

		$out[] = '<h2>' . esc_html__( 'Enforcement', 'accessproof-for-woocommerce' ) . '</h2>';
		$out[] = '<p>' . esc_html__( 'If you are not satisfied with our response, you may be able to raise the issue with the accessibility enforcement body in your country.', 'accessproof-for-woocommerce' )
			. ' <strong>' . esc_html__( '[Add the relevant national enforcement body and link for your market before publishing.]', 'accessproof-for-woocommerce' ) . '</strong></p>';

		$out[] = '<h2>' . esc_html__( 'How this statement was prepared', 'accessproof-for-woocommerce' ) . '</h2>';
		$scope_label = in_array( 'draft', $audit['statuses'], true )
			? __( 'published, draft and private products', 'accessproof-for-woocommerce' )
			: __( 'published products', 'accessproof-for-woocommerce' );
		$out[] = '<p>' . sprintf(
			/* translators: 1: number of products, 2: product scope, 3: number of images, 4: statement detection result. */
			esc_html__( 'Prepared with AccessProof for WooCommerce from a local check of %1$d products (%2$s) and %3$d unique product images. An existing accessibility statement was %4$s in published pages, menus, template parts and widgets at the time of the check. Coverage is limited to catalog data and page content; theme templates and third-party services need separate manual review.', 'accessproof-for-woocommerce' ),
			(int) $audit['scanned_products'],
			esc_html( $scope_label ),
			(int) $counts['unique_images'],
			$statement['detected']
				? esc_html__( 'detected', 'accessproof-for-woocommerce' )
				: esc_html__( 'not detected', 'accessproof-for-woocommerce' )
		) . '</p>';
		$out[] = '<p><em>' . esc_html__( 'Continuous technical baseline monitoring. Not legal advice or a legal audit.', 'accessproof-for-woocommerce' ) . '</em></p>';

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
				'check'  => __( 'WooCommerce active', 'accessproof-for-woocommerce' ),
				'result' => 'not_detected',
				'detail' => __( 'WooCommerce is not active, so checkout and template checks cannot run. Catalog checks still work on existing product data.', 'accessproof-for-woocommerce' ),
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
				'check'  => __( 'Checkout page found', 'accessproof-for-woocommerce' ),
				'result' => 'detected',
				'detail' => $is_block
					? __( 'Checkout uses the WooCommerce Checkout block. Labels and errors are rendered by the block; test them with a screen reader and keyboard before relying on this check.', 'accessproof-for-woocommerce' )
					: ( $is_code
						? __( 'Checkout uses the [woocommerce_checkout] shortcode. Field labels below come from WooCommerce field definitions; your theme decides how they are rendered.', 'accessproof-for-woocommerce' )
						: __( 'Checkout page exists but neither the Checkout block nor the shortcode was detected in its content. A page builder or custom template may be in use — manual review needed.', 'accessproof-for-woocommerce' ) ),
			);
		} else {
			$rows[] = array(
				'check'  => __( 'Checkout page found', 'accessproof-for-woocommerce' ),
				'result' => 'not_detected',
				'detail' => __( 'No WooCommerce checkout page is configured (WooCommerce → Settings → Advanced).', 'accessproof-for-woocommerce' ),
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
						$missing[] = $section . '.' . $key . ( ! empty( $field['required'] ) ? ' (' . __( 'required', 'accessproof-for-woocommerce' ) . ')' : '' );
					}
				}
			}
			$rows[] = array(
				'check'  => __( 'Checkout fields have labels', 'accessproof-for-woocommerce' ),
				'result' => empty( $missing ) ? 'detected' : 'issue',
				'detail' => empty( $missing )
					/* translators: %d: number of checkout fields. */
					? sprintf( __( 'All %d non-hidden checkout fields define a label in WooCommerce. Whether each label is visibly rendered and programmatically associated depends on your theme/checkout type — verify on the live checkout.', 'accessproof-for-woocommerce' ), $total )
					/* translators: 1: number of fields, 2: field list. */
					: sprintf( __( '%1$d checkout fields define no label: %2$s. Placeholder-only fields are a common barrier; add real labels via your checkout customisation.', 'accessproof-for-woocommerce' ), count( $missing ), implode( ', ', $missing ) ),
			);
		} else {
			$rows[] = array(
				'check'  => __( 'Checkout fields have labels', 'accessproof-for-woocommerce' ),
				'result' => 'manual',
				'detail' => __( 'Checkout field definitions could not be read in wp-admin (common with block checkout). Review labels on the live checkout instead.', 'accessproof-for-woocommerce' ),
			);
		}

		// Heading order inside shop page + one sample product description.
		$heading_sources = array();
		$shop_id         = function_exists( 'wc_get_page_id' ) ? (int) wc_get_page_id( 'shop' ) : 0;
		if ( $shop_id > 0 ) {
			$heading_sources[] = array(
				'label'   => __( 'Shop page content', 'accessproof-for-woocommerce' ),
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
					__( 'Sample product description (%s)', 'accessproof-for-woocommerce' ),
					get_the_title( $sample[0] )
				),
				'content' => (string) get_post_field( 'post_content', $sample[0] ),
			);
		}
		if ( empty( $heading_sources ) ) {
			$rows[] = array(
				'check'  => __( 'Heading order in page content', 'accessproof-for-woocommerce' ),
				'result' => 'manual',
				'detail' => __( 'No shop page or published product content to inspect. Theme headings cannot be checked from wp-admin.', 'accessproof-for-woocommerce' ),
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
					'detail' => __( 'No headings found in the stored content. Headings added by your theme or builder are not visible to this check.', 'accessproof-for-woocommerce' ),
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
					__( 'Stored content headings: %1$s. Skipped levels: %2$d. H1s in content: %3$d (your theme usually adds the page H1, so an extra content H1 can duplicate it). Theme/template headings are not included.', 'accessproof-for-woocommerce' ),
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
			'check'  => __( 'Icon-only controls have accessible names', 'accessproof-for-woocommerce' ),
			'result' => $empty_menu_titles > 0 ? 'issue' : 'manual',
			'detail' => $empty_menu_titles > 0
				/* translators: %d: number of menu items. */
				? sprintf( __( '%d menu items have empty titles, which often render as icon-only links with no accessible name. Check them, plus cart/search/filter/gallery icons, on the live store.', 'accessproof-for-woocommerce' ), $empty_menu_titles )
				: __( 'No empty-titled menu items detected. Cart, search, filter and gallery icon buttons are rendered by your theme and cannot be verified from wp-admin — check their accessible names manually.', 'accessproof-for-woocommerce' ),
		);

		$rows[] = array(
			'check'  => __( 'Checkout errors are announced and described', 'accessproof-for-woocommerce' ),
			'result' => 'manual',
			'detail' => __( 'Submit the live checkout with missing/invalid details using keyboard and a screen reader. Errors should be listed, linked to fields, and not conveyed by colour alone. Payment-provider fields need the same test.', 'accessproof-for-woocommerce' ),
		);

		return $rows;
	}

	/* -----------------------------------------------------------------
	 * License validation (optional paid external service)
	 * ----------------------------------------------------------------- */

	/** Stored license/registration state (never the key itself). */
	private static function license_state() {
		$state = get_option( ACCESSPROOF_WOO_LICENSE_OPTION, array() );
		return is_array( $state ) ? $state : array();
	}

	/** Merge a patch into the stored license state. */
	private static function save_license_state( $patch ) {
		$state = array_merge( self::license_state(), $patch );
		update_option( ACCESSPROOF_WOO_LICENSE_OPTION, $state, false );
		return $state;
	}

	/**
	 * Identity of a site URL for registration comparisons. The www and
	 * apex forms of a host are the same store, as are http/https; the
	 * path still distinguishes subdirectory installs.
	 */
	private static function site_identity( $url ) {
		$host = strtolower( (string) wp_parse_url( (string) $url, PHP_URL_HOST ) );
		if ( 0 === strpos( $host, 'www.' ) ) {
			$host = substr( $host, 4 );
		}
		$path = '/' . trim( (string) wp_parse_url( (string) $url, PHP_URL_PATH ), '/' );
		return $host . ( '/' === $path ? '' : $path );
	}

	/**
	 * True only when this site is registered AND we hold its evidence
	 * link. A legacy state registered before evidence links were stored
	 * returns false, so the next "Validate now" registers once to
	 * retrieve the link (the merchant never received the old one).
	 */
	private static function is_registered_for_current_site( $state = null ) {
		if ( null === $state ) {
			$state = self::license_state();
		}
		if ( empty( $state['registered'] ) || empty( $state['evidence_url'] ) ) {
			return false;
		}
		$registered_site = ! empty( $state['registered_site_url'] )
			? (string) $state['registered_site_url']
			: home_url( '/' );
		return self::site_identity( $registered_site ) === self::site_identity( home_url( '/' ) );
	}

	/**
	 * Only ever store/show an evidence link on our own service origin,
	 * so a compromised or spoofed response cannot plant a phishing
	 * link in wp-admin.
	 */
	private static function trusted_evidence_url( $url ) {
		$url  = trim( (string) $url );
		$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		$path = (string) wp_parse_url( $url, PHP_URL_PATH );
		if ( 'https' !== strtolower( (string) wp_parse_url( $url, PHP_URL_SCHEME ) )
			|| 'accessproof.omnilert.tech' !== $host
			|| 0 !== strpos( $path, '/evidence/' ) ) {
			return '';
		}
		return esc_url_raw( $url );
	}

	/**
	 * Merchant-facing explanation per license reason. Each reason gets
	 * its own next step; none of them says "keep pressing Validate
	 * now" for a state that retrying cannot change.
	 */
	private static function license_reason_message( $reason, $code = 0 ) {
		switch ( $reason ) {
			case 'activation_limit_reached':
				return __( 'This license is already activated on the maximum number of stores (Store covers 1 store; Agency covers 5 stores), so this store was not added. Note that www.yourstore.com and yourstore.com count as the same store. Pressing “Validate now” again will not change this: either use the key on the store it was first activated on, upgrade to Agency for more stores, or email hi@omnilert.tech from your purchase email and we will move the activation. Free features are unaffected.', 'accessproof-for-woocommerce' );
			case 'unknown_benefit':
				return __( 'Your key was found, but the plan attached to it is not one the AccessProof service recognises — this usually means the key belongs to a different product, or there is a plan-mapping problem on our side. Retrying will not fix it. Email hi@omnilert.tech from your purchase email (please do not send the full key) and we will sort it out. Free features are unaffected.', 'accessproof-for-woocommerce' );
			case 'storage_not_configured':
			case 'storage_error':
				return __( 'Your key could not be checked because the AccessProof service storage is not fully configured on our side yet. This does not mean your key is wrong, and there is no need to keep retrying — email hi@omnilert.tech if it persists, or try “Validate now” once later. Free features are unaffected.', 'accessproof-for-woocommerce' );
			case 'not_configured':
			case 'not_yet_configured':
			case 'service_not_configured':
			case 'benefit_mapping_not_configured':
				return __( 'Your key is saved, but the AccessProof license service is not fully configured yet (founding-pilot onboarding), so the key could not be checked. This does not mean your key is wrong, and repeated validation will not change it until onboarding is switched on for your store. Free features are unaffected; contact hi@omnilert.tech if you expected activation by now.', 'accessproof-for-woocommerce' );
			case 'expired':
				return __( 'That license key has expired, so monitoring is not active for this store. Renew your subscription, then press “Validate now” once with the renewed key. Your existing evidence link, if you have one, stays readable. Free features are unaffected.', 'accessproof-for-woocommerce' );
			case 'revoked':
				return __( 'That license key has been revoked, so monitoring is not active for this store. If you did not cancel or request a refund, email hi@omnilert.tech from your purchase email. Retrying validation will not reactivate a revoked key. Free features are unaffected.', 'accessproof-for-woocommerce' );
			case 'not_active':
			case 'unknown_status':
				return __( 'That license key is not currently active (for example, payment is pending or the subscription is paused), so monitoring is not active for this store. Check your subscription status with the payment provider; once it is active again, press “Validate now” once. Free features are unaffected.', 'accessproof-for-woocommerce' );
			case 'rate_limited':
				return __( 'Too many validation attempts in a short period, so the service paused checks for this key. Wait about an hour, then press “Validate now” once. Your key is saved and free features are unaffected.', 'accessproof-for-woocommerce' );
			case 'unreachable':
			case 'upstream_unreachable':
			case 'upstream_error':
				return __( 'The license service could not be reached, so your key has not been checked yet — this does not mean the key is wrong. Your key is saved; free features are unaffected. Try “Validate now” once later.', 'accessproof-for-woocommerce' );
			case 'evidence_url_missing':
				return __( 'The service accepted the registration but did not return an evidence-pack link, so onboarding is not finished. Press “Validate now” once later to retry registration; if it persists, email hi@omnilert.tech. Free features are unaffected.', 'accessproof-for-woocommerce' );
			case 'invalid':
			case 'not_found':
			case 'missing_key':
				return __( 'That license key was not recognised for this store. Check you pasted the whole key from your purchase email, with no extra spaces. If it still fails, email hi@omnilert.tech from your purchase email (please do not send the full key). Free features are unaffected.', 'accessproof-for-woocommerce' );
			default:
				if ( 503 === (int) $code ) {
					return self::license_reason_message( 'not_configured', $code );
				}
				if ( in_array( (int) $code, array( 401, 403, 404 ), true ) ) {
					return self::license_reason_message( 'invalid', $code );
				}
				return __( 'The license service returned an unexpected response, so your key has not been checked yet — this does not mean the key is wrong. Your key is saved and free features are unaffected. Try “Validate now” once later; if it persists, email hi@omnilert.tech.', 'accessproof-for-woocommerce' );
		}
	}

	/** Map a service reason to the stored/displayed license status. */
	private static function license_status_for_reason( $reason, $code = 0 ) {
		$known = array(
			'activation_limit_reached',
			'unknown_benefit',
			'storage_not_configured',
			'storage_error',
			'benefit_mapping_not_configured',
			'expired',
			'revoked',
			'not_active',
			'unknown_status',
			'rate_limited',
			'upstream_unreachable',
			'upstream_error',
		);
		if ( in_array( $reason, $known, true ) ) {
			return $reason;
		}
		if ( in_array( $reason, array( 'not_configured', 'not_yet_configured', 'service_not_configured' ), true ) || 503 === (int) $code ) {
			return 'not_configured';
		}
		if ( in_array( $reason, array( 'invalid', 'not_found', 'missing_key' ), true )
			|| in_array( (int) $code, array( 401, 403, 404 ), true ) ) {
			return 'invalid';
		}
		return 'unreachable';
	}

	/**
	 * Validate a license key against the AccessProof service.
	 * Sends only the key and this site's home URL. Fails gracefully:
	 * network problems never break wp-admin or the free features.
	 *
	 * Registration (which issues/rotates the evidence-pack link) runs
	 * ONLY when this site is not already registered with a stored
	 * evidence link — re-validating an already-registered site never
	 * rotates a link the merchant may have shared. Rotation is the
	 * separate, explicit "Rotate evidence link" action.
	 *
	 * @return array{status:string,message:string,plan:string,registered:bool,reason:string,evidence_url:string}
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
				'status'       => 'unreachable',
				'message'      => self::license_reason_message( 'unreachable' ),
				'plan'         => '',
				'registered'   => self::is_registered_for_current_site(),
				'reason'       => 'unreachable',
				'evidence_url' => '',
			);
		}

		$code   = (int) wp_remote_retrieve_response_code( $response );
		$body   = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		$reason = '';
		if ( is_array( $body ) && isset( $body['reason'] ) ) {
			$reason = sanitize_key( (string) $body['reason'] );
		} elseif ( is_array( $body ) && isset( $body['error'] ) ) {
			$reason = sanitize_key( (string) $body['error'] );
		}
		$plan = '';
		if ( is_array( $body ) && isset( $body['plan'] ) ) {
			$plan = sanitize_text_field( (string) $body['plan'] );
		} elseif ( is_array( $body ) && isset( $body['tier'] ) && $body['tier'] ) {
			$plan = sanitize_text_field( (string) $body['tier'] );
		}

		if ( 200 === $code && is_array( $body ) && ! empty( $body['valid'] ) ) {
			$state = self::license_state();
			if ( self::is_registered_for_current_site( $state ) ) {
				// Already registered: do NOT re-register. Re-registering
				// rotates the evidence token and would silently break
				// any evidence link already shared.
				return array(
					'status'       => 'valid',
					'message'      => __( 'License validated. This site is already registered for the AccessProof founding pilot, so your existing evidence-pack link is unchanged (see below). Use “Run scan now” for an on-demand scan, or “Rotate evidence link” only if you need to invalidate the current link.', 'accessproof-for-woocommerce' ),
					'plan'         => $plan,
					'registered'   => true,
					'reason'       => '',
					'evidence_url' => self::trusted_evidence_url( isset( $state['evidence_url'] ) ? $state['evidence_url'] : '' ),
				);
			}
			$registration = self::register_site( $license_key, false );
			return array(
				'status'       => 'valid',
				'message'      => $registration['ok']
					? __( 'License validated and this site is registered for the AccessProof founding pilot. Your dated evidence-pack link is saved below — keep it private, as anyone with the link can view the pack. Monitoring is being onboarded for founding-pilot stores; use “Run scan now” for an on-demand scan in the meantime.', 'accessproof-for-woocommerce' )
					: sprintf(
						/* translators: %s: registration failure explanation. */
						__( 'License validated, but site registration did not complete, so founding-pilot onboarding is not finished yet. %s', 'accessproof-for-woocommerce' ),
						$registration['message']
					),
				'plan'         => $plan,
				'registered'   => ! empty( $registration['ok'] ),
				'reason'       => $registration['ok'] ? '' : $registration['reason'],
				'evidence_url' => $registration['evidence_url'],
			);
		}

		$status = self::license_status_for_reason( $reason, $code );
		return array(
			'status'       => $status,
			'message'      => self::license_reason_message( '' !== $reason ? $reason : $status, $code ),
			'plan'         => $plan,
			'registered'   => self::is_registered_for_current_site(),
			'reason'       => '' !== $reason ? $reason : $status,
			'evidence_url' => '',
		);
	}

	/**
	 * Register this site for founding-pilot monitoring after a valid
	 * license, and store the evidence-pack link it returns.
	 *
	 * The evidence token is issued (rotated) by the service on every
	 * registration, so this must only run when the site is not already
	 * registered for the current site URL, or when an administrator
	 * explicitly rotates the link ($force_rotate). Sends the license
	 * key, home URL and the site admin email (so drift alerts and
	 * onboarding can reach the merchant).
	 *
	 * @return array{ok:bool,evidence_url:string,reason:string,message:string,already:bool,rotated:bool}
	 */
	private static function register_site( $license_key, $force_rotate = false ) {
		$state = self::license_state();
		if ( ! $force_rotate && self::is_registered_for_current_site( $state ) ) {
			return array(
				'ok'           => true,
				'evidence_url' => self::trusted_evidence_url( $state['evidence_url'] ),
				'reason'       => '',
				'message'      => '',
				'already'      => true,
				'rotated'      => false,
			);
		}

		$admin_email = sanitize_email( (string) get_option( 'admin_email' ) );
		$response    = wp_remote_post(
			ACCESSPROOF_WOO_REGISTER_URL,
			array(
				'timeout'   => 15,
				'sslverify' => true,
				'headers'   => array( 'Content-Type' => 'application/json' ),
				'body'      => wp_json_encode(
					array(
						'license_key' => $license_key,
						'site_url'    => home_url( '/' ),
						'admin_email' => $admin_email,
						'plugin'      => 'accessproof-woo',
						'version'     => ACCESSPROOF_WOO_VERSION,
					)
				),
			)
		);
		if ( is_wp_error( $response ) ) {
			return array(
				'ok'           => false,
				'evidence_url' => '',
				'reason'       => 'unreachable',
				'message'      => self::license_reason_message( 'unreachable' ),
				'already'      => false,
				'rotated'      => false,
			);
		}

		$code         = (int) wp_remote_retrieve_response_code( $response );
		$body         = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		$evidence_url = is_array( $body ) && isset( $body['evidence_url'] )
			? self::trusted_evidence_url( (string) $body['evidence_url'] )
			: '';

		if ( $code >= 200 && $code < 300 && '' !== $evidence_url ) {
			$had_previous = ! empty( $state['evidence_url'] );
			$patch        = array(
				'registered'           => true,
				'registered_site_url'  => is_array( $body ) && isset( $body['site_url'] )
					? esc_url_raw( (string) $body['site_url'] )
					: home_url( '/' ),
				'evidence_url'         => $evidence_url,
				'evidence_token_state' => 'active',
				'evidence_registered_at' => ! empty( $state['evidence_registered_at'] )
					? (int) $state['evidence_registered_at']
					: time(),
			);
			if ( $force_rotate || $had_previous ) {
				$patch['evidence_rotated_at'] = time();
			}
			if ( is_array( $body ) && isset( $body['tier'] ) && $body['tier'] ) {
				$patch['plan'] = sanitize_text_field( (string) $body['tier'] );
			}
			if ( is_array( $body ) && isset( $body['sites_allowed'] ) ) {
				$patch['sites_allowed'] = absint( $body['sites_allowed'] );
			}
			self::save_license_state( $patch );
			delete_transient( ACCESSPROOF_WOO_STATUS_TRANSIENT );
			return array(
				'ok'           => true,
				'evidence_url' => $evidence_url,
				'reason'       => '',
				'message'      => '',
				'already'      => false,
				'rotated'      => (bool) $force_rotate,
			);
		}

		$reason = '';
		if ( is_array( $body ) && isset( $body['error'] ) ) {
			$reason = sanitize_key( (string) $body['error'] );
		} elseif ( is_array( $body ) && isset( $body['reason'] ) ) {
			$reason = sanitize_key( (string) $body['reason'] );
		}
		if ( $code >= 200 && $code < 300 && '' === $reason ) {
			$reason = 'evidence_url_missing';
		}
		// Failure preserves any previously stored evidence link: the old
		// token is only invalidated by a successful re-registration.
		return array(
			'ok'           => false,
			'evidence_url' => '',
			'reason'       => '' !== $reason ? $reason : 'unreachable',
			'message'      => self::license_reason_message( '' !== $reason ? $reason : 'unreachable', $code ),
			'already'      => false,
			'rotated'      => false,
		);
	}

	private static function license_notice_code( $result ) {
		if ( 'valid' === $result['status'] && empty( $result['registered'] ) ) {
			return 'license_valid_unregistered';
		}
		return 'license_' . $result['status'];
	}

	private static function store_license_result( $result ) {
		$patch = array(
			'status'     => $result['status'],
			'reason'     => isset( $result['reason'] ) ? $result['reason'] : '',
			'message'    => isset( $result['message'] ) ? $result['message'] : '',
			'checked_at' => time(),
		);
		if ( ! empty( $result['plan'] ) ) {
			$patch['plan'] = $result['plan'];
		}
		if ( isset( $result['registered'] ) ) {
			$patch['registered'] = ! empty( $result['registered'] );
		}
		// Evidence-link fields are owned by register_site(); merging here
		// preserves them across validations that do not re-register.
		self::save_license_state( $patch );
		delete_transient( ACCESSPROOF_WOO_STATUS_TRANSIENT );
	}

	/**
	 * Normalise a drift payload from scan-now / site-status responses.
	 * Tolerates the shapes the service returns today
	 * ({drift:{previous_score,score_delta,regressions,alert}}) and
	 * flatter variants, so a service-side field rename degrades to
	 * "no notice" rather than a broken admin screen.
	 *
	 * @return array|null {alert,score,previous_score,score_delta,regressions}
	 */
	private static function normalize_drift( $body ) {
		if ( ! is_array( $body ) ) {
			return null;
		}
		$drift = null;
		foreach ( array( 'drift', 'drift_alert', 'alert' ) as $key ) {
			if ( isset( $body[ $key ] ) && is_array( $body[ $key ] ) ) {
				$drift = $body[ $key ];
				break;
			}
		}
		if ( null === $drift && isset( $body['latest'] ) && is_array( $body['latest'] )
			&& isset( $body['latest']['drift'] ) && is_array( $body['latest']['drift'] ) ) {
			$drift = $body['latest']['drift'];
		}
		$score = null;
		foreach ( array( 'score', 'latest_score', 'current_score' ) as $key ) {
			if ( isset( $body[ $key ] ) && is_numeric( $body[ $key ] ) ) {
				$score = (int) $body[ $key ];
				break;
			}
		}
		if ( null === $drift ) {
			if ( isset( $body['drift_alert'] ) && true === $body['drift_alert'] ) {
				return array(
					'alert'          => true,
					'score'          => $score,
					'previous_score' => null,
					'score_delta'    => null,
					'regressions'    => array(),
				);
			}
			return null;
		}
		if ( null === $score && isset( $drift['score'] ) && is_numeric( $drift['score'] ) ) {
			$score = (int) $drift['score'];
		}
		if ( null === $score && isset( $drift['current_score'] ) && is_numeric( $drift['current_score'] ) ) {
			$score = (int) $drift['current_score'];
		}
		$previous = isset( $drift['previous_score'] ) && is_numeric( $drift['previous_score'] )
			? (int) $drift['previous_score'] : null;
		$delta    = isset( $drift['score_delta'] ) && is_numeric( $drift['score_delta'] )
			? (int) $drift['score_delta']
			: ( null !== $score && null !== $previous ? $score - $previous : null );
		$regressions = array();
		if ( isset( $drift['regressions'] ) && is_array( $drift['regressions'] ) ) {
			foreach ( array_slice( $drift['regressions'], 0, 5 ) as $regression ) {
				$regressions[] = sanitize_text_field( (string) $regression );
			}
		}
		$alert = ! empty( $drift['alert'] )
			|| ( null !== $delta && $delta <= -10 )
			|| ! empty( $regressions );
		return array(
			'alert'          => $alert,
			'score'          => $score,
			'previous_score' => $previous,
			'score_delta'    => $delta,
			'regressions'    => $regressions,
		);
	}

	/**
	 * On-demand scan via the service (POST /api/site/scan-now with the
	 * license key and site URL). Stores the score/drift summary for
	 * display; the full dated findings live in the evidence pack.
	 *
	 * @return array{ok:bool,score:?int,coverage:?int,drift:?array,reason:string,message:string}
	 */
	private static function scan_now( $license_key ) {
		$response = wp_remote_post(
			ACCESSPROOF_WOO_SCAN_NOW_URL,
			array(
				'timeout'   => 30,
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
			return array(
				'ok' => false, 'score' => null, 'coverage' => null, 'drift' => null,
				'reason' => 'unreachable', 'message' => self::license_reason_message( 'unreachable' ),
			);
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( $code >= 200 && $code < 300 && is_array( $body ) && isset( $body['score'] ) && is_numeric( $body['score'] ) ) {
			$score    = max( 0, min( 100, (int) $body['score'] ) );
			$coverage = null;
			if ( isset( $body['coverage_percent'] ) && is_numeric( $body['coverage_percent'] ) ) {
				$coverage = (int) $body['coverage_percent'];
			} elseif ( isset( $body['coverage']['coverage_percent'] ) && is_numeric( $body['coverage']['coverage_percent'] ) ) {
				$coverage = (int) $body['coverage']['coverage_percent'];
			}
			$drift = self::normalize_drift( $body );
			self::save_license_state(
				array(
					'last_scan' => array(
						'score'       => $score,
						'coverage'    => $coverage,
						'scanned_at'  => time(),
						'drift_alert' => $drift ? ! empty( $drift['alert'] ) : false,
						'score_delta' => $drift ? $drift['score_delta'] : null,
						'regressions' => $drift ? $drift['regressions'] : array(),
					),
				)
			);
			delete_transient( ACCESSPROOF_WOO_STATUS_TRANSIENT );
			return array(
				'ok' => true, 'score' => $score, 'coverage' => $coverage, 'drift' => $drift,
				'reason' => '', 'message' => '',
			);
		}
		$reason = '';
		if ( is_array( $body ) && isset( $body['error'] ) ) {
			$reason = sanitize_key( (string) $body['error'] );
		} elseif ( is_array( $body ) && isset( $body['reason'] ) ) {
			$reason = sanitize_key( (string) $body['reason'] );
		}
		return array(
			'ok' => false, 'score' => null, 'coverage' => null, 'drift' => null,
			'reason'  => '' !== $reason ? $reason : 'unreachable',
			'message' => self::license_reason_message( '' !== $reason ? $reason : 'unreachable', $code ),
		);
	}

	/**
	 * Site status (latest score + drift) from the service, cached in a
	 * 6-hour transient so wp-admin loads do not call out every time.
	 * Only runs for a registered site with a saved key. The license
	 * key is sent in a header first; if the service answers that it
	 * needs the key as a query parameter, we retry once that way.
	 * Failures are cached too (no hammering a down service) and simply
	 * mean no drift notice until the cache expires or a scan/validate
	 * clears it.
	 *
	 * @return array|null {checked_at,ok,score,drift}
	 */
	private static function site_status() {
		$settings = self::settings();
		if ( '' === (string) $settings['license_key'] || ! self::is_registered_for_current_site() ) {
			return null;
		}
		$cached = get_transient( ACCESSPROOF_WOO_STATUS_TRANSIENT );
		if ( is_array( $cached ) && isset( $cached['checked_at'] ) ) {
			return $cached;
		}

		$site_url = home_url( '/' );
		$attempts = array(
			array(
				'url'     => add_query_arg( 'site_url', $site_url, ACCESSPROOF_WOO_STATUS_URL ),
				'headers' => array(
					'Authorization'          => 'Bearer ' . $settings['license_key'],
					'X-AccessProof-License'  => $settings['license_key'],
					'X-AccessProof-Site-Url' => $site_url,
				),
			),
			array(
				'url'     => add_query_arg(
					array(
						'license_key' => (string) $settings['license_key'],
						'site_url'    => $site_url,
					),
					ACCESSPROOF_WOO_STATUS_URL
				),
				'headers' => array(),
			),
		);

		$status = array(
			'checked_at' => time(),
			'ok'         => false,
			'score'      => null,
			'drift'      => null,
		);
		foreach ( $attempts as $index => $attempt ) {
			$response = wp_remote_get(
				$attempt['url'],
				array(
					'timeout'   => 5,
					'sslverify' => true,
					'headers'   => $attempt['headers'],
				)
			);
			if ( is_wp_error( $response ) ) {
				break;
			}
			$code = (int) wp_remote_retrieve_response_code( $response );
			$body = json_decode( (string) wp_remote_retrieve_body( $response ), true );
			if ( $code >= 200 && $code < 300 && is_array( $body ) ) {
				$drift  = self::normalize_drift( $body );
				$score  = null;
				foreach ( array( 'score', 'latest_score', 'current_score' ) as $key ) {
					if ( isset( $body[ $key ] ) && is_numeric( $body[ $key ] ) ) {
						$score = (int) $body[ $key ];
						break;
					}
				}
				if ( null === $score && $drift && null !== $drift['score'] ) {
					$score = $drift['score'];
				}
				$status = array(
					'checked_at' => time(),
					'ok'         => true,
					'score'      => $score,
					'drift'      => $drift,
				);
				break;
			}
			// Retry once with query-parameter auth only when the service
			// says the header attempt lacked credentials.
			$reason = '';
			if ( is_array( $body ) && isset( $body['error'] ) ) {
				$reason = sanitize_key( (string) $body['error'] );
			} elseif ( is_array( $body ) && isset( $body['reason'] ) ) {
				$reason = sanitize_key( (string) $body['reason'] );
			}
			$needs_query_auth = in_array( $reason, array( 'missing_key', 'missing_license', 'missing_license_key', 'unauthorized', 'invalid' ), true )
				|| in_array( $code, array( 400, 401 ), true );
			if ( 0 !== $index || ! $needs_query_auth ) {
				break;
			}
		}
		set_transient( ACCESSPROOF_WOO_STATUS_TRANSIENT, $status, 6 * HOUR_IN_SECONDS );
		return $status;
	}

	/**
	 * Drift admin notice: administrators only, only for a registered
	 * site, backed by the 6-hour-cached site-status check.
	 */
	public static function drift_admin_notice() {
		if ( ! is_admin() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$status = self::site_status();
		if ( ! $status || empty( $status['ok'] ) || empty( $status['drift'] ) || empty( $status['drift']['alert'] ) ) {
			return;
		}
		$drift = $status['drift'];
		$state = self::license_state();
		echo '<div class="notice notice-warning"><p><strong>'
			. esc_html__( 'AccessProof drift alert:', 'accessproof-for-woocommerce' ) . '</strong> ';
		if ( null !== $drift['previous_score'] && null !== $drift['score'] ) {
			echo sprintf(
				/* translators: 1: previous score, 2: latest score, 3: signed change. */
				esc_html__( 'your storefront baseline score dropped from %1$d to %2$d (%3$s).', 'accessproof-for-woocommerce' ),
				(int) $drift['previous_score'],
				(int) $drift['score'],
				esc_html( ( $drift['score_delta'] > 0 ? '+' : '' ) . (string) (int) $drift['score_delta'] )
			) . ' ';
		} elseif ( null !== $drift['score'] ) {
			echo sprintf(
				/* translators: %d: latest score. */
				esc_html__( 'your latest storefront baseline score is %d and a regression was detected.', 'accessproof-for-woocommerce' ),
				(int) $drift['score']
			) . ' ';
		} else {
			echo esc_html__( 'a regression was detected in your storefront baseline.', 'accessproof-for-woocommerce' ) . ' ';
		}
		if ( ! empty( $drift['regressions'] ) ) {
			echo sprintf(
				/* translators: %s: comma-separated regressed check names. */
				esc_html__( 'Regressed checks: %s.', 'accessproof-for-woocommerce' ),
				esc_html( implode( ', ', $drift['regressions'] ) )
			) . ' ';
		}
		$evidence_url = isset( $state['evidence_url'] ) ? self::trusted_evidence_url( $state['evidence_url'] ) : '';
		if ( '' !== $evidence_url ) {
			echo '<a href="' . esc_url( $evidence_url ) . '" target="_blank" rel="noopener noreferrer">'
				. esc_html__( 'View your dated evidence pack', 'accessproof-for-woocommerce' ) . '</a> · ';
		}
		echo '<a href="' . esc_url( admin_url( 'admin.php?page=accessproof-woo-settings' ) ) . '">'
			. esc_html__( 'Run a fresh scan from AccessProof settings', 'accessproof-for-woocommerce' ) . '</a>.';
		echo '</p></div>';
	}

	/**
	 * Evidence-pack link + monitoring actions. The link itself is a
	 * bearer credential (anyone with it can view the pack), so it is
	 * shown only to users with manage_options, on both the dashboard
	 * and settings screens.
	 */
	private static function render_evidence_section( $context ) {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$settings     = self::settings();
		$state        = self::license_state();
		$has_key      = '' !== (string) $settings['license_key'];
		$evidence_url = isset( $state['evidence_url'] ) ? self::trusted_evidence_url( $state['evidence_url'] ) : '';
		$registered   = self::is_registered_for_current_site( $state );
		$return_page  = 'dashboard' === $context ? 'accessproof-woo' : 'accessproof-woo-settings';

		echo '<h2>' . esc_html__( 'Evidence pack & monitoring (paid founding pilot)', 'accessproof-for-woocommerce' ) . '</h2>';
		if ( ! $has_key ) {
			echo '<p>' . esc_html__( 'No license key saved. The free plugin is complete on its own; the optional paid founding pilot adds weekly re-scans, drift alerts and a dated evidence pack (dated findings, coverage, scan history and manual-review items).', 'accessproof-for-woocommerce' )
				. ( 'dashboard' === $context
					? ' <a href="' . esc_url( admin_url( 'admin.php?page=accessproof-woo-settings' ) ) . '">' . esc_html__( 'Add a license key in Settings', 'accessproof-for-woocommerce' ) . '</a>.'
					: '' )
				. '</p>';
			return;
		}

		if ( '' !== $evidence_url && $registered ) {
			echo '<p>' . esc_html__( 'This site is registered. Your dated evidence pack records findings, coverage, scan history and manual-review items:', 'accessproof-for-woocommerce' ) . '</p>';
			echo '<p><a class="button button-primary" href="' . esc_url( $evidence_url ) . '" target="_blank" rel="noopener noreferrer">'
				. esc_html__( 'Open evidence pack', 'accessproof-for-woocommerce' ) . '</a></p>';
			if ( 'settings' === $context ) {
				echo '<p><label for="apw-evidence-url">' . esc_html__( 'Evidence-pack link (keep private — anyone with this link can view the pack):', 'accessproof-for-woocommerce' ) . '</label><br>'
					. '<input type="text" class="large-text code" id="apw-evidence-url" readonly value="' . esc_attr( $evidence_url ) . '" onclick="this.select()"></p>';
			}
			$meta = array();
			if ( ! empty( $state['registered_site_url'] ) ) {
				$meta[] = sprintf(
					/* translators: %s: registered site URL. */
					__( 'Registered site: %s', 'accessproof-for-woocommerce' ),
					(string) $state['registered_site_url']
				);
			}
			if ( ! empty( $state['evidence_registered_at'] ) ) {
				$meta[] = sprintf(
					/* translators: %s: date/time. */
					__( 'Link issued: %s', 'accessproof-for-woocommerce' ),
					date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $state['evidence_registered_at'] )
				);
			}
			if ( ! empty( $state['evidence_rotated_at'] ) ) {
				$meta[] = sprintf(
					/* translators: %s: date/time. */
					__( 'Last rotated: %s', 'accessproof-for-woocommerce' ),
					date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $state['evidence_rotated_at'] )
				);
			}
			if ( ! empty( $meta ) ) {
				echo '<p class="description">' . esc_html( implode( ' · ', $meta ) ) . '</p>';
			}
			echo '<p class="description">' . esc_html__( '“Validate now” does not change this link. It only changes if you explicitly rotate it below (settings) or the registered site URL changes.', 'accessproof-for-woocommerce' ) . '</p>';
		} elseif ( ! empty( $state['registered'] ) && '' === $evidence_url ) {
			echo '<p>' . esc_html__( 'This site was registered before evidence-pack links were stored in the plugin, so no link is saved here yet. Press “Validate now” once in Settings and the plugin will register once to retrieve and save your evidence-pack link.', 'accessproof-for-woocommerce' ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'This site is not registered yet, so there is no evidence-pack link. Validate the license in Settings; on a valid license the plugin registers this site once and saves the evidence-pack link here.', 'accessproof-for-woocommerce' ) . '</p>';
		}

		if ( ! empty( $state['last_scan'] ) && is_array( $state['last_scan'] ) && isset( $state['last_scan']['score'] ) ) {
			$last = $state['last_scan'];
			echo '<p>' . sprintf(
				/* translators: 1: score, 2: coverage or empty, 3: date/time, 4: drift summary. */
				esc_html__( 'Last on-demand scan: %1$d/100%2$s on %3$s.%4$s', 'accessproof-for-woocommerce' ),
				(int) $last['score'],
				isset( $last['coverage'] ) && null !== $last['coverage']
					? sprintf(
						/* translators: %d: coverage percent. */
						esc_html__( ' (coverage %d%%)', 'accessproof-for-woocommerce' ),
						(int) $last['coverage']
					)
					: '',
				esc_html( date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), isset( $last['scanned_at'] ) ? (int) $last['scanned_at'] : time() ) ),
				! empty( $last['drift_alert'] )
					? ' ' . esc_html__( 'Drift alert: the score dropped or a check regressed versus the previous scan — see the evidence pack.', 'accessproof-for-woocommerce' )
					: ( isset( $last['score_delta'] ) && null !== $last['score_delta']
						? ' ' . sprintf(
							/* translators: %s: signed score change. */
							esc_html__( 'Change versus previous scan: %s.', 'accessproof-for-woocommerce' ),
							esc_html( ( $last['score_delta'] > 0 ? '+' : '' ) . (string) (int) $last['score_delta'] )
						)
						: '' )
			) . '</p>';
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="apw-refresh-form">'
			. '<input type="hidden" name="action" value="accessproof_scan_now">'
			. '<input type="hidden" name="return_page" value="' . esc_attr( $return_page ) . '">';
		wp_nonce_field( 'accessproof_scan_now' );
		echo '<button type="submit" class="button">' . esc_html__( 'Run scan now', 'accessproof-for-woocommerce' ) . '</button> '
			. '<span class="description">' . esc_html__( 'Scans your public storefront page via AccessProof, stores the dated result in your evidence pack, and reports the score and any drift here.', 'accessproof-for-woocommerce' ) . '</span></form>';

		if ( 'settings' === $context && '' !== $evidence_url && $registered ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="apw-refresh-form">'
				. '<input type="hidden" name="action" value="accessproof_rotate_evidence">';
			wp_nonce_field( 'accessproof_rotate_evidence' );
			echo '<button type="submit" class="button" data-apw-confirm="'
				. esc_attr__( 'Rotate the evidence-pack link? The current link will stop working immediately, including anywhere you have shared it. A new link will be saved here.', 'accessproof-for-woocommerce' )
				. '">' . esc_html__( 'Rotate evidence link', 'accessproof-for-woocommerce' ) . '</button> '
				. '<span class="description"><strong>' . esc_html__( 'Warning:', 'accessproof-for-woocommerce' ) . '</strong> '
				. esc_html__( 'rotating immediately invalidates the current evidence-pack link everywhere it has been shared. Only rotate if the link may have leaked. “Validate now” never rotates it.', 'accessproof-for-woocommerce' )
				. '</span></form>';
		}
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
			delete_transient( ACCESSPROOF_WOO_STATUS_TRANSIENT );
		} elseif ( '' !== $posted_key && $posted_key !== $old_key ) {
			$settings['license_key'] = $posted_key;
			$key_changed             = true;
			// A different key means a different license: the previous
			// key's registration/evidence link must not carry over or
			// block registration under the new key.
			delete_option( ACCESSPROOF_WOO_LICENSE_OPTION );
			delete_transient( ACCESSPROOF_WOO_STATUS_TRANSIENT );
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
		// validate_license() registers only when unregistered for this
		// site, so this never rotates a shared evidence link.
		$result = self::validate_license( (string) $settings['license_key'] );
		self::store_license_result( $result );
		self::redirect_with_notice( 'accessproof-woo-settings', self::license_notice_code( $result ) );
	}

	/**
	 * Explicit evidence-link rotation: the ONLY action that
	 * re-registers an already-registered site (invalidating the old
	 * link). Administrator-only, nonce-checked, and the settings UI
	 * warns + confirms before submitting.
	 */
	public static function handle_rotate_evidence() {
		self::require_manage_options();
		check_admin_referer( 'accessproof_rotate_evidence' );
		$settings = self::settings();
		if ( '' === (string) $settings['license_key'] ) {
			self::redirect_with_notice( 'accessproof-woo-settings', 'license_missing' );
		}
		$registration = self::register_site( (string) $settings['license_key'], true );
		if ( $registration['ok'] ) {
			self::redirect_with_notice( 'accessproof-woo-settings', 'evidence_rotated' );
		}
		self::redirect_with_notice(
			'accessproof-woo-settings',
			'evidence_rotate_failed',
			array( 'apw_reason' => $registration['reason'] )
		);
	}

	/** On-demand scan; administrator-only (it spends the license). */
	public static function handle_scan_now() {
		self::require_manage_options();
		check_admin_referer( 'accessproof_scan_now' );
		$settings    = self::settings();
		$return_page = isset( $_POST['return_page'] ) ? sanitize_key( wp_unslash( $_POST['return_page'] ) ) : 'accessproof-woo-settings';
		if ( ! in_array( $return_page, array( 'accessproof-woo', 'accessproof-woo-settings' ), true ) ) {
			$return_page = 'accessproof-woo-settings';
		}
		if ( '' === (string) $settings['license_key'] ) {
			self::redirect_with_notice( 'accessproof-woo-settings', 'license_missing' );
		}
		$scan = self::scan_now( (string) $settings['license_key'] );
		if ( $scan['ok'] ) {
			$drift = $scan['drift'];
			self::redirect_with_notice(
				$return_page,
				'scan_done',
				array(
					'apw_score'       => (int) $scan['score'],
					'apw_coverage'    => null !== $scan['coverage'] ? (int) $scan['coverage'] : -1,
					'apw_delta'       => $drift && null !== $drift['score_delta'] ? (int) $drift['score_delta'] : 999,
					'apw_drift_alert' => $drift && ! empty( $drift['alert'] ) ? 1 : 0,
					'apw_regressions' => $drift ? count( $drift['regressions'] ) : 0,
				)
			);
		}
		self::redirect_with_notice(
			$return_page,
			'scan_failed',
			array( 'apw_reason' => $scan['reason'] )
		);
	}

	public static function handle_create_statement() {
		self::require_capability();
		if ( ! current_user_can( 'edit_pages' ) ) {
			wp_die( esc_html__( 'You need the edit_pages capability to create a draft accessibility statement page.', 'accessproof-for-woocommerce' ) );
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
				'post_title'   => __( 'Accessibility Statement', 'accessproof-for-woocommerce' ),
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
			__( 'AccessProof for WooCommerce', 'accessproof-for-woocommerce' ),
			__( 'AccessProof', 'accessproof-for-woocommerce' ),
			$cap,
			'accessproof-woo',
			array( __CLASS__, 'render_dashboard' ),
			'dashicons-universal-access-alt',
			58
		);
		add_submenu_page( 'accessproof-woo', __( 'Catalog audit', 'accessproof-for-woocommerce' ), __( 'Catalog audit', 'accessproof-for-woocommerce' ), $cap, 'accessproof-for-woocommerce', array( __CLASS__, 'render_dashboard' ) );
		add_submenu_page( 'accessproof-woo', __( 'Alt-text drafts', 'accessproof-for-woocommerce' ), __( 'Alt-text drafts', 'accessproof-for-woocommerce' ), $cap, 'accessproof-woo-drafts', array( __CLASS__, 'render_drafts' ) );
		add_submenu_page( 'accessproof-woo', __( 'Accessibility statement', 'accessproof-for-woocommerce' ), __( 'Statement', 'accessproof-for-woocommerce' ), $cap, 'accessproof-woo-statement', array( __CLASS__, 'render_statement' ) );
		add_submenu_page( 'accessproof-woo', __( 'Checkout & templates', 'accessproof-for-woocommerce' ), __( 'Checkout & templates', 'accessproof-for-woocommerce' ), $cap, 'accessproof-woo-checkout', array( __CLASS__, 'render_checkout' ) );
		add_submenu_page( 'accessproof-woo', __( 'AccessProof settings', 'accessproof-for-woocommerce' ), __( 'Settings', 'accessproof-for-woocommerce' ), $cap, 'accessproof-woo-settings', array( __CLASS__, 'render_settings' ) );
	}

	private static function notice_text( $code ) {
		$notices = array(
			'settings_saved'    => array( 'success', __( 'Settings saved.', 'accessproof-for-woocommerce' ) ),
			'license_valid'     => array( 'success', __( 'License validated. If this site was already registered, your existing evidence-pack link is unchanged; if it has just registered, the new evidence-pack link is saved in the “Evidence pack & monitoring” section below. Monitoring is being onboarded for founding-pilot stores.', 'accessproof-for-woocommerce' ) ),
			'license_valid_unregistered' => array( 'warning', __( 'License validated, but site registration did not complete, so founding-pilot onboarding is not finished yet and no evidence-pack link is saved. Because the site is not registered yet, pressing “Validate now” once later safely retries registration. Free features are unaffected.', 'accessproof-for-woocommerce' ) ),
			'evidence_rotated'  => array( 'success', __( 'Evidence-pack link rotated. The old link no longer works anywhere it was shared; the new link is saved in the “Evidence pack & monitoring” section below.', 'accessproof-for-woocommerce' ) ),
			'license_invalid'   => array( 'error', __( 'That license key was not recognised for this store. Free features are unaffected.', 'accessproof-for-woocommerce' ) ),
			'license_unreachable' => array( 'warning', __( 'The license service could not be reached, so your key has not been checked yet — this does not mean the key is wrong. Your key is saved and free features are unaffected; try “Validate now” later.', 'accessproof-for-woocommerce' ) ),
			'license_not_configured' => array( 'warning', __( 'Your key is saved, but the AccessProof license service is not fully configured yet (founding-pilot onboarding), so the key could not be checked. This does not mean your key is wrong. Free features are unaffected; try “Validate now” later or contact hi@omnilert.tech.', 'accessproof-for-woocommerce' ) ),
			'license_forbidden' => array( 'error', __( 'Only a site administrator can change or remove the AccessProof license key. No license change was saved.', 'accessproof-for-woocommerce' ) ),
			'license_missing'   => array( 'warning', __( 'Enter a license key first, then validate.', 'accessproof-for-woocommerce' ) ),
			'email_invalid'     => array( 'error', __( 'That contact email address is not valid, so settings were not saved. Fix the email and try again.', 'accessproof-for-woocommerce' ) ),
			'audit_refreshed'   => array( 'success', __( 'Audit cache cleared. Results below were re-scanned just now.', 'accessproof-for-woocommerce' ) ),
			'statement_failed'  => array( 'error', __( 'The draft statement page could not be created. Check your page permissions and try again.', 'accessproof-for-woocommerce' ) ),
			'alts_none'         => array( 'warning', __( 'No alt text was written. Select at least one image with non-empty draft text.', 'accessproof-for-woocommerce' ) ),
		);
		if ( isset( $notices[ $code ] ) ) {
			return $notices[ $code ];
		}
		// Per-reason license notices (activation limit, unknown benefit,
		// storage/configuration, expiry, ...): the explanation and next
		// step come from license_reason_message(), never a generic retry.
		if ( 0 === strpos( $code, 'license_' ) ) {
			$reason = substr( $code, strlen( 'license_' ) );
			$type   = in_array( $reason, array( 'activation_limit_reached', 'unknown_benefit', 'expired', 'revoked', 'invalid' ), true )
				? 'error' : 'warning';
			return array( $type, self::license_reason_message( $reason ) );
		}
		return null;
	}

	private static function page_header( $title ) {
		self::require_capability();
		echo '<div class="wrap apw-wrap">';
		echo '<h1>' . esc_html( $title ) . '</h1>';
		if ( ! self::woo_active() ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'WooCommerce is not active. Catalog checks still run on existing product data, but checkout checks need WooCommerce.', 'accessproof-for-woocommerce' ) . '</p></div>';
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
				esc_html__( 'Alt text / decorative marking written for %1$d image(s). %2$d skipped (empty draft, invalid image, or no permission to edit that attachment).', 'accessproof-for-woocommerce' ),
				esc_html( (string) $updated ),
				esc_html( (string) $skipped )
			) . '</p></div>';
		} elseif ( 'scan_done' === $code ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only scan summary, integers only.
			$score = isset( $_GET['apw_score'] ) ? max( 0, min( 100, intval( wp_unslash( $_GET['apw_score'] ) ) ) ) : 0;
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only scan summary, integers only.
			$coverage = isset( $_GET['apw_coverage'] ) ? intval( wp_unslash( $_GET['apw_coverage'] ) ) : -1;
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only scan summary, integers only.
			$delta = isset( $_GET['apw_delta'] ) ? intval( wp_unslash( $_GET['apw_delta'] ) ) : 999;
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only scan summary, integers only.
			$drift_alert = isset( $_GET['apw_drift_alert'] ) ? absint( wp_unslash( $_GET['apw_drift_alert'] ) ) : 0;
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only scan summary, integers only.
			$regressions = isset( $_GET['apw_regressions'] ) ? absint( wp_unslash( $_GET['apw_regressions'] ) ) : 0;
			echo '<div class="notice notice-' . ( $drift_alert ? 'warning' : 'success' ) . ' is-dismissible"><p>' . sprintf(
				/* translators: 1: score, 2: coverage suffix, 3: drift/change suffix. */
				esc_html__( 'Scan complete: %1$d/100%2$s. The dated result was stored in your evidence pack.%3$s', 'accessproof-for-woocommerce' ),
				esc_html( (string) $score ),
				$coverage >= 0 ? sprintf(
					/* translators: %d: coverage percent. */
					esc_html__( ' (coverage %d%%)', 'accessproof-for-woocommerce' ),
					esc_html( (string) $coverage )
				) : '',
				$drift_alert
					? ' ' . sprintf(
						/* translators: 1: signed score change, 2: regressed check count. */
						esc_html__( 'Drift alert: change versus the previous scan is %1$s with %2$d regressed check(s) — open the evidence pack for the dated findings.', 'accessproof-for-woocommerce' ),
						esc_html( 999 === $delta ? '—' : ( $delta > 0 ? '+' : '' ) . (string) $delta ),
						esc_html( (string) $regressions )
					)
					: ( 999 !== $delta ? ' ' . sprintf(
						/* translators: %s: signed score change. */
						esc_html__( 'Change versus previous scan: %s. No drift alert.', 'accessproof-for-woocommerce' ),
						esc_html( ( $delta > 0 ? '+' : '' ) . (string) $delta )
					) : ' ' . esc_html__( 'No previous scan to compare against yet, so no drift was calculated.', 'accessproof-for-woocommerce' ) )
			) . '</p></div>';
		} elseif ( 'scan_failed' === $code || 'evidence_rotate_failed' === $code ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only reason code, mapped through an allow-listed message table.
			$reason = isset( $_GET['apw_reason'] ) ? sanitize_key( wp_unslash( $_GET['apw_reason'] ) ) : 'unreachable';
			echo '<div class="notice notice-warning is-dismissible"><p>' . sprintf(
				/* translators: 1: action that failed, 2: reason explanation. */
				esc_html__( '%1$s did not complete. %2$s', 'accessproof-for-woocommerce' ),
				'scan_failed' === $code
					? esc_html__( 'The on-demand scan', 'accessproof-for-woocommerce' )
					: esc_html__( 'Evidence-link rotation (your current link still works)', 'accessproof-for-woocommerce' ),
				esc_html( self::license_reason_message( $reason ) )
			) . '</p></div>';
		} elseif ( '' !== $code ) {
			$notice = self::notice_text( $code );
			if ( $notice ) {
				echo '<div class="notice notice-' . esc_attr( $notice[0] ) . ' is-dismissible"><p>' . esc_html( $notice[1] ) . '</p></div>';
			}
		}
	}

	private static function page_footer() {
		echo '<p class="apw-footer">' . esc_html__( 'AccessProof reports what it detects in catalog data and page content, with coverage limits stated on each screen. It never certifies compliance. Continuous technical baseline monitoring. Not legal advice or a legal audit.', 'accessproof-for-woocommerce' )
			. ' <a href="' . esc_url( ACCESSPROOF_WOO_HOME_URL ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'accessproof.omnilert.tech', 'accessproof-for-woocommerce' ) . '</a></p>';
		echo '</div>';
	}

	private static function coverage_note( $audit, $return_page = 'accessproof-woo' ) {
		$status_label = in_array( 'draft', $audit['statuses'], true )
			? __( 'published, draft and private products', 'accessproof-for-woocommerce' )
			: __( 'published products', 'accessproof-for-woocommerce' );
		echo '<p class="description">' . sprintf(
			/* translators: 1: product count, 2: variations scanned, 3: variations with images, 4: status label. */
			esc_html__( 'Coverage: %1$d products and %2$d variations scanned (%3$d with images; %4$s; featured, gallery and variation images). Category counts are per unique image; one image used by several products is counted once. Theme templates, PDFs and third-party embeds are not covered.', 'accessproof-for-woocommerce' ),
			(int) $audit['scanned_products'],
			(int) $audit['scanned_variations'],
			isset( $audit['variations_with_images'] ) ? (int) $audit['variations_with_images'] : (int) $audit['scanned_variations'],
			esc_html( $status_label )
		);
		if ( ! empty( $audit['truncated'] ) ) {
			echo ' <strong>' . esc_html__( 'Truncated: this catalog exceeds the 5,000-product / 5,000-variation per-run cap (variations counted with or without images), so results are partial and unscanned products may have more issues. Fix the highest-priority items, then refresh.', 'accessproof-for-woocommerce' ) . '</strong>';
		}
		if ( ! empty( $audit['generated_at'] ) ) {
			echo ' ' . sprintf(
				/* translators: %s: date/time the audit was generated. */
				esc_html__( 'Audit generated %1$s%2$s; it refreshes automatically when products or images change.', 'accessproof-for-woocommerce' ),
				esc_html( date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $audit['generated_at'] ) ),
				! empty( $audit['from_cache'] ) ? esc_html__( ' (cached)', 'accessproof-for-woocommerce' ) : ''
			);
		}
		echo '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="apw-refresh-form">'
			. '<input type="hidden" name="action" value="accessproof_refresh_audit">'
			. '<input type="hidden" name="return_page" value="' . esc_attr( $return_page ) . '">';
		wp_nonce_field( 'accessproof_refresh_audit' );
		echo '<button type="submit" class="button">' . esc_html__( 'Refresh audit now', 'accessproof-for-woocommerce' ) . '</button></form>';
	}

	/** Render statement evidence/possible lists (escaped). */
	private static function statement_evidence_list( $items ) {
		echo '<ul class="apw-evidence">';
		foreach ( $items as $item ) {
			echo '<li><strong>' . esc_html( $item['source'] ) . ':</strong> ';
			echo ! empty( $item['url'] )
				? '<a href="' . esc_url( $item['url'] ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( $item['label'] ) . '</a>'
				: esc_html( $item['label'] );
			if ( ! empty( $item['edit'] ) ) {
				echo ' (<a href="' . esc_url( $item['edit'] ) . '">' . esc_html__( 'edit', 'accessproof-for-woocommerce' ) . '</a>)';
			}
			echo '</li>';
		}
		echo '</ul>';
	}

	/** Warning HTML when one attachment is shared by multiple products. */
	private static function shared_warning( $row ) {
		$product_count = isset( $row['product_count'] )
			? (int) $row['product_count']
			: ( isset( $row['product_ids'] ) ? count( $row['product_ids'] ) : 0 );
		if ( $product_count <= 1 ) {
			return '';
		}
		$count_label = ! empty( $row['product_count_capped'] )
			/* translators: %d: minimum number of products sharing this image. */
			? sprintf( esc_html__( 'at least %d', 'accessproof-for-woocommerce' ), $product_count )
			: esc_html( (string) $product_count );
		return '<br><span class="apw-shared-warning">' . sprintf(
			/* translators: %s: number (or minimum number) of products sharing this image. */
			esc_html__( 'Shared image: used by %s products. Alt text lives on the attachment, so approving writes it for every product using this image, and the draft is based on the first product listed. Check it fits all of them, or use separate image copies per product.', 'accessproof-for-woocommerce' ),
			$count_label // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped above.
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
			$title    = '' !== $ctx['title'] ? $ctx['title'] : __( '(untitled product)', 'accessproof-for-woocommerce' );
			$labels[] = ( $edit
				? '<a href="' . esc_url( $edit ) . '">' . esc_html( $title ) . '</a>'
				: esc_html( $title ) )
				. ' <span class="description">(' . esc_html( $ctx['role'] ) . ')</span>';
		}
		$total_uses = isset( $row['context_count'] ) ? (int) $row['context_count'] : count( $row['contexts'] );
		if ( $total_uses > 3 ) {
			/* translators: %d: number of additional uses of this image. */
			$labels[] = sprintf( esc_html__( '+%d more uses', 'accessproof-for-woocommerce' ), $total_uses - 3 );
		}
		return implode( '<br>', $labels );
	}

	private static function pagination_links( $page_slug, $current, $total_pages ) {
		if ( $total_pages <= 1 ) {
			return;
		}
		// Windowed pagination: at the 5,000-row cap there are 100 pages,
		// so never render one link per page — first/last plus a window
		// around the current page, with ellipses for the gaps.
		$pages = array( 1, $total_pages );
		for ( $i = max( 1, $current - 2 ); $i <= min( $total_pages, $current + 2 ); $i++ ) {
			$pages[] = $i;
		}
		$pages = array_values( array_unique( $pages ) );
		sort( $pages );
		echo '<div class="tablenav"><div class="tablenav-pages">';
		$previous = 0;
		foreach ( $pages as $i ) {
			if ( $previous && $i > $previous + 1 ) {
				echo '<span class="tablenav-pages-navspan" aria-hidden="true">…</span> ';
			}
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
			$previous = $i;
		}
		echo '</div></div>';
	}

	private static function current_page_number() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only pagination.
		return isset( $_GET['apw_paged'] ) ? max( 1, absint( wp_unslash( $_GET['apw_paged'] ) ) ) : 1;
	}

	public static function render_dashboard() {
		self::page_header( __( 'AccessProof — Catalog audit', 'accessproof-for-woocommerce' ) );
		$audit     = self::audit_catalog();
		$counts    = $audit['counts'];
		$statement = self::check_statement();

		$cards = array(
			array( __( 'Unique product images', 'accessproof-for-woocommerce' ), $counts['unique_images'], '' ),
			array( __( 'Missing alt text', 'accessproof-for-woocommerce' ), $counts['missing'], 'missing' ),
			array( __( 'Filename-only alt', 'accessproof-for-woocommerce' ), $counts['filename_only'], 'filename_only' ),
			array( __( 'Duplicated alt', 'accessproof-for-woocommerce' ), $counts['duplicated'], 'duplicated' ),
			array( __( 'Alt repeats title', 'accessproof-for-woocommerce' ), $counts['title_repeated'], 'title_repeated' ),
			array( __( 'Intentionally decorative (empty alt)', 'accessproof-for-woocommerce' ), isset( $counts['decorative'] ) ? $counts['decorative'] : 0, '' ),
			array( __( 'Images with no detected issue', 'accessproof-for-woocommerce' ), $counts['clean'], '' ),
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
				esc_html__( '%d product image references point to attachments that no longer exist and were skipped.', 'accessproof-for-woocommerce' ),
				(int) $counts['broken_refs']
			) . '</p>';
		}

		echo '<h2>' . esc_html__( 'Accessibility statement', 'accessproof-for-woocommerce' ) . '</h2>';
		if ( $statement['detected'] ) {
			echo '<p>' . esc_html__( 'Detected (strong match) in published pages, menus, template parts or widgets:', 'accessproof-for-woocommerce' ) . '</p>';
			self::statement_evidence_list( $statement['evidence'] );
		} else {
			echo '<p>' . esc_html__( 'Not detected: no strong match (statement slug, statement/policy title or link) in published pages, menus (including footer locations), template parts or widgets. A page that merely mentions accessibility does not count. Detection uses English terms only (“accessibility” / “accessibility statement”), so a statement published only under a non-English title or slug will be missed; a statement in a theme template, PDF or external page would also not be seen.', 'accessproof-for-woocommerce' )
				. ' <a href="' . esc_url( admin_url( 'admin.php?page=accessproof-woo-statement' ) ) . '">' . esc_html__( 'Generate an honest draft from these findings', 'accessproof-for-woocommerce' ) . '</a>.</p>';
		}
		if ( ! empty( $statement['possible'] ) ) {
			echo '<p>' . esc_html__( 'Possible accessibility references (mentions only — not counted as a detected statement; check whether one of these is your statement, and if so give it a statement title/slug and link it from your footer):', 'accessproof-for-woocommerce' ) . '</p>';
			self::statement_evidence_list( $statement['possible'] );
		}

		// Evidence-pack link + scan-now (manage_options only; the link
		// is a bearer credential and is never shown to shop managers).
		self::render_evidence_section( 'dashboard' );

		echo '<h2>' . esc_html__( 'Prioritised fix list', 'accessproof-for-woocommerce' ) . '</h2>';
		if ( empty( $audit['rows'] ) ) {
			echo '<p>' . esc_html__( 'No catalog alt-text issues detected in the scanned products. Keep it that way: new products are where baselines usually drift. Manual checks (keyboard, contrast, checkout errors) still apply — see Checkout & templates.', 'accessproof-for-woocommerce' ) . '</p>';
		} else {
			echo '<p>' . sprintf(
				/* translators: %s: link to alt-text drafts screen. */
				esc_html__( 'Highest impact first: missing alt text, then filename-only, title-repeated and duplicated. Review and approve draft text on the %s screen — nothing is written without your approval.', 'accessproof-for-woocommerce' ),
				'<a href="' . esc_url( admin_url( 'admin.php?page=accessproof-woo-drafts' ) ) . '">' . esc_html__( 'Alt-text drafts', 'accessproof-for-woocommerce' ) . '</a>'
			) . '</p>';

			$per_page    = 50;
			$total_pages = (int) ceil( count( $audit['rows'] ) / $per_page );
			$current     = min( self::current_page_number(), max( 1, $total_pages ) );
			$rows        = array_slice( $audit['rows'], ( $current - 1 ) * $per_page, $per_page );

			echo '<table class="widefat striped apw-table"><thead><tr>';
			echo '<th scope="col">' . esc_html__( 'Image', 'accessproof-for-woocommerce' ) . '</th>';
			echo '<th scope="col">' . esc_html__( 'Used by', 'accessproof-for-woocommerce' ) . '</th>';
			echo '<th scope="col">' . esc_html__( 'Current alt text', 'accessproof-for-woocommerce' ) . '</th>';
			echo '<th scope="col">' . esc_html__( 'Issues', 'accessproof-for-woocommerce' ) . '</th>';
			echo '<th scope="col">' . esc_html__( 'Priority', 'accessproof-for-woocommerce' ) . '</th>';
			echo '</tr></thead><tbody>';
			foreach ( $rows as $row ) {
				$priority_label = $row['priority'] >= 80
					? __( 'High', 'accessproof-for-woocommerce' )
					: ( $row['priority'] >= 50 ? __( 'Medium', 'accessproof-for-woocommerce' ) : __( 'Low', 'accessproof-for-woocommerce' ) );
				echo '<tr>';
				echo '<td>' . wp_get_attachment_image( $row['attachment_id'], array( 48, 48 ), true, array( 'class' => 'apw-thumb' ) ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- core-generated img tag.
				echo '<td>' . self::context_label( $row ) . self::shared_warning( $row ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in helpers.
				echo '<td>' . ( '' === trim( $row['alt'] )
					? '<em>' . esc_html__( '(empty)', 'accessproof-for-woocommerce' ) . '</em>'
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
		self::page_header( __( 'AccessProof — Alt-text drafts', 'accessproof-for-woocommerce' ) );
		$audit = self::audit_catalog();
		self::coverage_note( $audit, 'accessproof-woo-drafts' );
		echo '<p>' . esc_html__( 'Drafts are built from each product name, its attributes and categories. Edit any draft, tick the images you approve, then apply. Nothing is written to your media library until you approve it here. Good alt text describes the image for someone who cannot see it — check each draft against the actual photo. If an image is purely decorative and conveys no product information, tick Approve and “Decorative” for it instead of approving draft text: its alt stays intentionally empty and it stops counting as missing.', 'accessproof-for-woocommerce' ) . '</p>';

		if ( empty( $audit['rows'] ) ) {
			echo '<p>' . esc_html__( 'No images need draft alt text right now.', 'accessproof-for-woocommerce' ) . '</p>';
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
		echo '<th scope="col"><label><input type="checkbox" class="apw-select-all"> ' . esc_html__( 'Approve', 'accessproof-for-woocommerce' ) . '</label></th>';
		echo '<th scope="col">' . esc_html__( 'Image', 'accessproof-for-woocommerce' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Used by / issues', 'accessproof-for-woocommerce' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Draft alt text (editable)', 'accessproof-for-woocommerce' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Single', 'accessproof-for-woocommerce' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( $rows as $row ) {
			$id       = (int) $row['attachment_id'];
			$can_edit = current_user_can( 'edit_post', $id );
			echo '<tr>';
			echo '<td><label class="screen-reader-text" for="apw-select-' . esc_attr( (string) $id ) . '">' . esc_html__( 'Approve this draft', 'accessproof-for-woocommerce' ) . '</label>'
				. '<input type="checkbox" id="apw-select-' . esc_attr( (string) $id ) . '" name="selected[]" value="' . esc_attr( (string) $id ) . '"' . disabled( ! $can_edit, true, false ) . '></td>';
			echo '<td>' . wp_get_attachment_image( $id, array( 64, 64 ), true, array( 'class' => 'apw-thumb' ) ) . '</td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- core-generated img tag.
			echo '<td>' . self::context_label( $row ) . self::shared_warning( $row ) . '<br>' . self::issue_badges( $row['issues'] ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in helpers.
				. '<br><span class="description">' . esc_html__( 'Current:', 'accessproof-for-woocommerce' ) . ' '
				. ( '' === trim( $row['alt'] ) ? esc_html__( '(empty)', 'accessproof-for-woocommerce' ) : esc_html( $row['alt'] ) )
				. '</span>'
				. ( $can_edit ? '' : '<br><span class="description">' . esc_html__( 'You do not have permission to edit this attachment, so it cannot be approved here.', 'accessproof-for-woocommerce' ) . '</span>' )
				. '</td>';
			echo '<td><label class="screen-reader-text" for="apw-draft-' . esc_attr( (string) $id ) . '">' . esc_html__( 'Draft alt text', 'accessproof-for-woocommerce' ) . '</label>'
				. '<input type="text" class="large-text" id="apw-draft-' . esc_attr( (string) $id ) . '" name="alt_draft[' . esc_attr( (string) $id ) . ']" value="' . esc_attr( $row['suggestion'] ) . '" maxlength="250"' . disabled( ! $can_edit, true, false ) . '>'
				. '<p><label><input type="checkbox" name="decorative[' . esc_attr( (string) $id ) . ']" value="1"' . disabled( ! $can_edit, true, false ) . '> '
				. esc_html__( 'Decorative — empty alt is intentional (image conveys no product information)', 'accessproof-for-woocommerce' ) . '</label></p></td>';
			echo '<td><button type="submit" class="button" name="approve_single" value="' . esc_attr( (string) $id ) . '"' . disabled( ! $can_edit, true, false ) . '>' . esc_html__( 'Approve', 'accessproof-for-woocommerce' ) . '</button></td>';
			echo '</tr>';
		}
		echo '</tbody></table>';
		echo '<p><button type="submit" class="button button-primary apw-bulk-approve">' . esc_html__( 'Apply approved alt text', 'accessproof-for-woocommerce' ) . '</button></p>';
		echo '</form>';
		self::pagination_links( 'accessproof-woo-drafts', $current, $total_pages );
		self::page_footer();
	}

	public static function render_statement() {
		self::page_header( __( 'AccessProof — Accessibility statement', 'accessproof-for-woocommerce' ) );
		$statement = self::check_statement();
		$settings  = self::settings();
		$contact   = '' !== $settings['contact_email'] ? $settings['contact_email'] : get_option( 'admin_email' );

		if ( $statement['detected'] ) {
			echo '<p>' . esc_html__( 'An accessibility statement was detected (strong match — statement slug, statement/policy title, or a link to one):', 'accessproof-for-woocommerce' ) . '</p>';
			self::statement_evidence_list( $statement['evidence'] );
			echo '<p class="description">' . esc_html__( 'Detection only proves a page or link exists — not that its contents are accurate or current. Detection uses English terms only (“accessibility” / “accessibility statement”). Regenerate a draft below whenever findings change, and keep the published statement dated.', 'accessproof-for-woocommerce' ) . '</p>';
		} else {
			echo '<p>' . esc_html__( 'No accessibility statement was detected: no strong match (statement slug, statement/policy title or link) in published pages, menus (including footer locations), template parts or widgets. A page or link that merely mentions accessibility does not count. Detection uses English terms only (“accessibility” / “accessibility statement”), so a statement published only under a non-English title or slug (for example Barrierefreiheit or accessibilité) will be missed, as will a statement page with an unrelated title and slug that nothing links to. If one exists in a theme template, PDF or external page, this check also cannot see it — link it from your footer so customers (and auditors) can find it.', 'accessproof-for-woocommerce' ) . '</p>';
		}
		if ( ! empty( $statement['possible'] ) ) {
			echo '<p>' . esc_html__( 'Possible accessibility references (mentions only — not counted as a detected statement). If one of these is your statement, give it a statement title/slug (for example “Accessibility statement” at /accessibility-statement/) and link it from your footer so customers and this check can find it:', 'accessproof-for-woocommerce' ) . '</p>';
			self::statement_evidence_list( $statement['possible'] );
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="apw-refresh-form">'
			. '<input type="hidden" name="action" value="accessproof_refresh_audit">'
			. '<input type="hidden" name="return_page" value="accessproof-woo-statement">';
		wp_nonce_field( 'accessproof_refresh_audit' );
		echo '<button type="submit" class="button">' . esc_html__( 'Re-check statement & refresh audit', 'accessproof-for-woocommerce' ) . '</button></form>';

		echo '<h2>' . esc_html__( 'Generate an honest draft', 'accessproof-for-woocommerce' ) . '</h2>';
		echo '<p>' . esc_html__( 'The draft is built from your actual catalog findings, lists known limitations and manual-review items, and never claims compliance. It is saved as a draft page only — it is not publish-ready. The draft starts with a red checklist and [bracketed placeholders] that must be replaced and the checklist deleted before you publish and link it from your footer.', 'accessproof-for-woocommerce' ) . '</p>';
		if ( ! current_user_can( 'edit_pages' ) ) {
			echo '<div class="notice notice-warning"><p>' . esc_html__( 'You can preview the draft below, but creating the draft page needs the edit_pages capability. Ask an editor or administrator to create it.', 'accessproof-for-woocommerce' ) . '</p></div>';
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="accessproof_create_statement">';
		wp_nonce_field( 'accessproof_create_statement' );
		echo '<table class="form-table" role="presentation"><tbody>';
		echo '<tr><th scope="row"><label for="apw-store-name">' . esc_html__( 'Store name', 'accessproof-for-woocommerce' ) . '</label></th>'
			. '<td><input type="text" class="regular-text" id="apw-store-name" name="store_name" value="' . esc_attr( get_bloginfo( 'name' ) ) . '"></td></tr>';
		echo '<tr><th scope="row"><label for="apw-contact-email">' . esc_html__( 'Accessibility contact email', 'accessproof-for-woocommerce' ) . '</label></th>'
			. '<td><input type="email" class="regular-text" id="apw-contact-email" name="contact_email" value="' . esc_attr( $contact ) . '">'
			. '<p class="description">' . esc_html__( 'A monitored inbox customers can use to report barriers.', 'accessproof-for-woocommerce' ) . '</p></td></tr>';
		echo '<tr><th scope="row"><label for="apw-response-days">' . esc_html__( 'Reply aim (working days)', 'accessproof-for-woocommerce' ) . '</label></th>'
			. '<td><input type="number" min="1" max="30" id="apw-response-days" name="response_days" value="5"></td></tr>';
		echo '<tr><th scope="row"><label for="apw-limitations">' . esc_html__( 'Extra known limitations', 'accessproof-for-woocommerce' ) . '</label></th>'
			. '<td><textarea class="large-text" rows="4" id="apw-limitations" name="extra_limitations" placeholder="' . esc_attr__( 'One per line, e.g. Size-guide PDFs are not yet tagged for screen readers.', 'accessproof-for-woocommerce' ) . '"></textarea>'
			. '<p class="description">' . esc_html__( 'Added to the limitations detected automatically. Honesty here is the point of the statement.', 'accessproof-for-woocommerce' ) . '</p></td></tr>';
		echo '</tbody></table>';
		echo '<p><button type="submit" class="button button-primary"' . disabled( ! current_user_can( 'edit_pages' ), true, false ) . '>' . esc_html__( 'Save draft statement page (draft only — not publish-ready)', 'accessproof-for-woocommerce' ) . '</button></p>';
		echo '</form>';

		echo '<h2>' . esc_html__( 'Preview (with the defaults above)', 'accessproof-for-woocommerce' ) . '</h2>';
		echo '<div class="notice notice-warning"><p>' . esc_html__( 'Preview only: the red checklist and [bracketed placeholders] below must be completed and removed before publishing. Do not publish the draft as-is.', 'accessproof-for-woocommerce' ) . '</p></div>';
		$preview = self::build_statement_html( get_bloginfo( 'name' ), $contact, 5, '' );
		echo '<div class="apw-preview">' . wp_kses_post( $preview ) . '</div>';
		self::page_footer();
	}

	public static function render_checkout() {
		self::page_header( __( 'AccessProof — Checkout & templates', 'accessproof-for-woocommerce' ) );
		echo '<p>' . esc_html__( 'These basics are checked through WordPress and WooCommerce APIs only — no theme surgery and no page fetching. Anything that depends on rendered output is marked “Manual review” rather than guessed.', 'accessproof-for-woocommerce' ) . '</p>';

		$labels = array(
			'detected'     => __( 'Detected', 'accessproof-for-woocommerce' ),
			'not_detected' => __( 'Not detected', 'accessproof-for-woocommerce' ),
			'issue'        => __( 'Issue found', 'accessproof-for-woocommerce' ),
			'manual'       => __( 'Manual review', 'accessproof-for-woocommerce' ),
		);
		echo '<table class="widefat striped apw-table"><thead><tr>';
		echo '<th scope="col">' . esc_html__( 'Check', 'accessproof-for-woocommerce' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Result', 'accessproof-for-woocommerce' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Detail & coverage', 'accessproof-for-woocommerce' ) . '</th>';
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
		self::page_header( __( 'AccessProof — Settings', 'accessproof-for-woocommerce' ) );
		$settings = self::settings();
		$license  = get_option( ACCESSPROOF_WOO_LICENSE_OPTION, array() );
		$has_key  = '' !== (string) $settings['license_key'];
		$masked   = $has_key ? '••••' . substr( (string) $settings['license_key'], -4 ) : '';
		$is_admin = current_user_can( 'manage_options' );

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="accessproof_save_settings">';
		wp_nonce_field( 'accessproof_save_settings' );
		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row"><label for="apw-include-drafts">' . esc_html__( 'Catalog scope', 'accessproof-for-woocommerce' ) . '</label></th><td>'
			. '<label><input type="checkbox" id="apw-include-drafts" name="include_drafts" value="1"' . checked( ! empty( $settings['include_drafts'] ), true, false ) . '> '
			. esc_html__( 'Also audit draft and private products (default: published only)', 'accessproof-for-woocommerce' ) . '</label></td></tr>';

		echo '<tr><th scope="row"><label for="apw-settings-contact">' . esc_html__( 'Accessibility contact email', 'accessproof-for-woocommerce' ) . '</label></th><td>'
			. '<input type="email" class="regular-text" id="apw-settings-contact" name="contact_email" value="' . esc_attr( $settings['contact_email'] ) . '">'
			. '<p class="description">' . esc_html__( 'Default contact used in generated statements. Leave blank to use the site admin email.', 'accessproof-for-woocommerce' ) . '</p></td></tr>';

		echo '<tr><th scope="row"><label for="apw-license-key">' . esc_html__( 'License key (optional paid founding pilot)', 'accessproof-for-woocommerce' ) . '</label></th><td>'
			. '<input type="password" class="regular-text" id="apw-license-key" name="license_key" value="" autocomplete="off" placeholder="'
			. esc_attr( $has_key ? $masked . ' ' . __( '(saved — enter a new key to replace)', 'accessproof-for-woocommerce' ) : __( 'Paste your AccessProof license key', 'accessproof-for-woocommerce' ) ) . '"'
			. disabled( ! $is_admin, true, false ) . '>';
		if ( ! $is_admin ) {
			echo '<p class="description">' . esc_html__( 'Only a site administrator can add, replace, remove or validate the license key. Shop managers can still run audits and approve alt text for attachments they can edit.', 'accessproof-for-woocommerce' ) . '</p>';
		}
		if ( $has_key ) {
			echo '<p><label><input type="checkbox" name="clear_license_key" value="1"' . disabled( ! $is_admin, true, false ) . '> ' . esc_html__( 'Remove saved license key', 'accessproof-for-woocommerce' ) . '</label></p>';
			if ( is_array( $license ) && ! empty( $license['status'] ) ) {
				$checked = ! empty( $license['checked_at'] )
					? date_i18n( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $license['checked_at'] )
					: '';
				$status_labels = array(
					'valid'                    => __( 'valid', 'accessproof-for-woocommerce' ),
					'invalid'                  => __( 'not recognised', 'accessproof-for-woocommerce' ),
					'activation_limit_reached' => __( 'valid key, but already activated on the maximum number of stores (Store 1, Agency 5)', 'accessproof-for-woocommerce' ),
					'unknown_benefit'          => __( 'key found, but its plan is not recognised by the service', 'accessproof-for-woocommerce' ),
					'expired'                  => __( 'expired', 'accessproof-for-woocommerce' ),
					'revoked'                  => __( 'revoked', 'accessproof-for-woocommerce' ),
					'not_active'               => __( 'not currently active', 'accessproof-for-woocommerce' ),
					'unknown_status'           => __( 'status not confirmed by the payment provider', 'accessproof-for-woocommerce' ),
					'rate_limited'             => __( 'checks paused after too many attempts (wait about an hour)', 'accessproof-for-woocommerce' ),
					'unreachable'              => __( 'not checked — service unreachable (key may still be valid)', 'accessproof-for-woocommerce' ),
					'upstream_unreachable'     => __( 'not checked — service unreachable (key may still be valid)', 'accessproof-for-woocommerce' ),
					'upstream_error'           => __( 'not checked — service error (key may still be valid)', 'accessproof-for-woocommerce' ),
					'not_configured'           => __( 'not checked — license service not fully configured yet (key may still be valid)', 'accessproof-for-woocommerce' ),
					'benefit_mapping_not_configured' => __( 'not checked — plan mapping not configured on the service yet (key may still be valid)', 'accessproof-for-woocommerce' ),
					'storage_not_configured'   => __( 'not checked — service storage not configured yet (key may still be valid)', 'accessproof-for-woocommerce' ),
					'storage_error'            => __( 'not checked — service storage error (key may still be valid)', 'accessproof-for-woocommerce' ),
				);
				$status_label  = isset( $status_labels[ $license['status'] ] ) ? $status_labels[ $license['status'] ] : $license['status'];
				echo '<p class="description">' . sprintf(
					/* translators: 1: license status, 2: plan, 3: registration state, 4: date/time. */
					esc_html__( 'Last validation: %1$s%2$s%3$s (%4$s).', 'accessproof-for-woocommerce' ),
					esc_html( $status_label ),
					! empty( $license['plan'] ) ? ' — ' . esc_html( $license['plan'] ) : '',
					! empty( $license['registered'] ) ? esc_html__( ' — site registered for founding pilot', 'accessproof-for-woocommerce' ) : '',
					esc_html( $checked )
				) . '</p>';
				if ( $is_admin && ! empty( $license['message'] ) ) {
					echo '<p class="description">' . esc_html( $license['message'] ) . '</p>';
				}
			}
		}
		echo '<p class="description">' . sprintf(
			/* translators: %s: AccessProof website link. */
			esc_html__( 'The free plugin is complete on its own. An optional paid AccessProof subscription (%s) is currently a founding pilot: monitoring (weekly re-scans and drift alerts) and dated evidence packs (dated findings, coverage, scan history and manual-review items) are being onboarded store by store for founding-pilot customers and are not yet a fully automated, self-serve service. Do not subscribe expecting instant automated monitoring — founding-pilot activation is arranged with you after registration. Store $29/mo for 1 store, Agency $79/mo for 5 stores.', 'accessproof-for-woocommerce' ),
			'<a href="' . esc_url( ACCESSPROOF_WOO_HOME_URL ) . '" target="_blank" rel="noopener noreferrer">accessproof.omnilert.tech</a>'
		) . '</p>';
		echo '<p class="description">' . sprintf(
			/* translators: 1: terms link, 2: privacy link. */
			esc_html__( 'External-service disclosure: when an administrator saves a new license key or presses “Validate now”, this plugin sends the license key and this site’s home URL to accessproof.omnilert.tech for license validation; after a valid license, if this site is not already registered, it also sends the site admin email to register the site and retrieve the evidence-pack link (re-validating a registered site does not re-register or change the link). Pressing “Run scan now” sends the license key and home URL for an on-demand scan, “Rotate evidence link” re-registers to issue a new link, and once registered the plugin checks site status for drift notices at most once every 6 hours (license key and home URL). No catalog, customer or order data is sent by this plugin, and there is no tracking. The free web grader on the website is separate and this plugin sends it nothing. Founding-pilot monitoring, once activated for your store, separately fetches your public store pages from our servers. Terms: %1$s · Privacy: %2$s', 'accessproof-for-woocommerce' ),
			'<a href="https://accessproof.omnilert.tech/terms" target="_blank" rel="noopener noreferrer">accessproof.omnilert.tech/terms</a>',
			'<a href="https://accessproof.omnilert.tech/privacy" target="_blank" rel="noopener noreferrer">accessproof.omnilert.tech/privacy</a>'
		) . '</p>';
		echo '</td></tr>';
		echo '</tbody></table>';
		echo '<p><button type="submit" class="button button-primary">' . esc_html__( 'Save settings', 'accessproof-for-woocommerce' ) . '</button></p>';
		echo '</form>';

		if ( $has_key && $is_admin ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="accessproof_validate_license">';
			wp_nonce_field( 'accessproof_validate_license' );
			echo '<p><button type="submit" class="button">' . esc_html__( 'Validate license now', 'accessproof-for-woocommerce' ) . '</button> '
				. '<span class="description">' . esc_html__( 'Safe to press again: if this site is already registered, validation does not re-register and your evidence-pack link stays the same.', 'accessproof-for-woocommerce' ) . '</span></p>';
			echo '</form>';
		}
		self::render_evidence_section( 'settings' );
		self::page_footer();
	}
}

register_activation_hook( __FILE__, array( 'AccessProof_Woo', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'AccessProof_Woo', 'deactivate' ) );
AccessProof_Woo::init();
