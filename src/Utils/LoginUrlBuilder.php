<?php

namespace Drupal\webform_identity_login\Utils;

use Drupal\Core\Url;

/**
 * Single builder for identity login URLs.
 *
 * Centralizes the query-string shape used by the Views URL fields and
 * the CiviCRM token subscriber, so the parameters that carry the login
 * token cannot drift between call sites. Only the data required by the
 * current two-step flow is included: the HMAC payload fields
 * (first_name/last_name/email, verified at pre-fill and submit) plus
 * cid/idtoken. The phone number is intentionally absent: it is not part
 * of the HMAC payload and must not leak into URLs, logs or referrers.
 */
class LoginUrlBuilder {

  /**
   * Builds an absolute identity login URL for a webform from a token.
   */
  public static function buildUrlFromToken(string $webform_id, string $token, string $cid, string $first_name, string $last_name, string $email): string {
    $url = Url::fromRoute('entity.webform.canonical', [
      'webform' => $webform_id,
    ], [
      'query' => [
        'idtoken' => $token,
        'cid' => $cid,
        'first_name' => $first_name,
        'last_name' => $last_name,
        'email' => $email,
      ],
      'absolute' => TRUE,
    ]);

    return $url->toString();
  }

  /**
   * Computes the identity token and builds the absolute login URL.
   */
  public static function buildUrl(string $webform_id, string $cid, string $first_name, string $last_name, string $email, string $secret_key): string {
    $token = HmacUtils::computeHmac($cid, $first_name, $last_name, $email, $secret_key);

    return self::buildUrlFromToken($webform_id, $token, $cid, $first_name, $last_name, $email);
  }

}
