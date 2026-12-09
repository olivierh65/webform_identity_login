<?php

namespace Drupal\webform_identity_login\Utils;

/**
 *
 */
class HmacUtils {

  /**
   * Durée de validité par défaut d'un token de connexion, en jours.
   *
   * Alignée sur le défaut du module contrib auto_login_url (30 jours).
   * Câblée par webform via le paramètre d'élément token_validity_days.
   */
  const DEFAULT_VALIDITY_DAYS = 30;

  /**
   * Lit la durée de validité (jours) depuis un élément composite.
   *
   * Absente/invalide (anciens webforms) ⇒ défaut. 0 ⇒ jamais expirant.
   *
   * @param array $element
   *   Élément identity_login_composite (initialisé ou décodé).
   */
  public static function tokenValidityDays(array $element): int {
    $value = $element['#token_validity_days'] ?? NULL;
    if ($value === NULL || $value === '' || !is_numeric($value)) {
      return self::DEFAULT_VALIDITY_DAYS;
    }
    return max(0, (int) $value);
  }

  /**
   *
   */
  public static function normalizeForHmac(string $value): string {
    // Remplacer les caractères accentués.
    $value = transliterator_transliterate('Any-Latin; Latin-ASCII', $value);
    // Mettre en minuscule.
    $value = strtolower($value);
    // Supprimer espaces, tirets, apostrophes, points.
    $value = preg_replace('/[\s\-\'\.]+/', '', $value);

    return $value;
  }

  /**
   * Calcule le HMAC d'identité.
   *
   * Sans $expires : payload historique cid|first|last|email (token
   * permanent). Avec $expires (> 0) : l'expiration signée est ajoutée
   * au payload, ce qui empêche de prolonger un token en modifiant
   * l'expiration portée par le token lui-même.
   */
  public static function computeHmac(string $cid, string $first_name, string $last_name, string $email, string $secret_key, int $expires = 0): string {
    $hmac_data = [
      $cid,
      self::normalizeForHmac($first_name),
      self::normalizeForHmac($last_name),
      self::normalizeForHmac($email),
    ];
    if ($expires > 0) {
      $hmac_data[] = (string) $expires;
    }
    return hash_hmac('sha256', implode('|', $hmac_data), $secret_key);
  }

  /**
   * Minte un token de connexion.
   *
   * Durée > 0 : token « expiry.signature », réutilisable autant de fois
   * que nécessaire jusqu'à l'expiration (pas d'usage unique, pas de
   * stockage). Durée = 0 : token permanent historique (HMAC seul).
   */
  public static function mintToken(string $cid, string $first_name, string $last_name, string $email, string $secret_key, int $validity_days = self::DEFAULT_VALIDITY_DAYS, ?int $now = NULL): string {
    if ($validity_days <= 0) {
      return self::computeHmac($cid, $first_name, $last_name, $email, $secret_key);
    }
    $now ??= time();
    $expires = $now + $validity_days * 86400;
    return $expires . '.' . self::computeHmac($cid, $first_name, $last_name, $email, $secret_key, $expires);
  }

  /**
   * Vérifie un token de connexion et son expiration éventuelle.
   *
   * - Token daté (« expiry.signature ») : rejeté si expiré ou si la
   *   signature (expiration incluse) ne correspond pas. Accepté même
   *   si la durée configurée est passée à 0 depuis son émission.
   * - Token permanent (HMAC seul) : accepté uniquement si la durée
   *   configurée pour ce webform vaut 0. Dès qu'une expiration est
   *   activée sur le webform, les anciens liens permanents cessent
   *   d'être valides.
   */
  public static function verifyToken(string $token, string $cid, string $first_name, string $last_name, string $email, string $secret_key, int $validity_days = self::DEFAULT_VALIDITY_DAYS, ?int $now = NULL): bool {
    $now ??= time();

    if (str_contains($token, '.')) {
      [$expires_string, $signature] = explode('.', $token, 2);
      if (!ctype_digit($expires_string)) {
        return FALSE;
      }
      $expires = (int) $expires_string;
      if ($expires < $now) {
        return FALSE;
      }
      $expected = self::computeHmac($cid, $first_name, $last_name, $email, $secret_key, $expires);
      return hash_equals($expected, $signature);
    }

    if ($validity_days > 0) {
      return FALSE;
    }
    $expected = self::computeHmac($cid, $first_name, $last_name, $email, $secret_key);
    return hash_equals($expected, $token);
  }

}
