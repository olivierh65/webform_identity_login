<?php

namespace Drupal\webform_identity_login\Plugin\views\field;

use Drupal\views\Plugin\views\field\FieldPluginBase;
use Drupal\views\ResultRow;

use Drupal\webform_identity_login\Utils\HmacUtils;

/**
 * Provides computed identity token information.
 *
 * @ViewsField("webform_identity_token")
 */
class WebformIdentityToken extends FieldPluginBase {

  /**
   * Override query() to prevent Views from adding this field to the SQL query.
   * This is a computed field with no corresponding database column.
   */
  public function query() {
    // Do nothing — this field is computed in PHP, not from the database.
  }

  /**
   * Renders the webform identity token.
   */
  public function render(ResultRow $values) {

    $submission = $this->getEntity($values);

    // Le token retourné est un credential de connexion : ne l'exposer
    // qu'aux utilisateurs pouvant effectivement voir la soumission.
    if (!$submission || !$submission->access('view')) {
      return '';
    }

    $infos = $this->getNeededInfos($submission);

    return $infos['idtoken'];
  }

  /**
   * Retreive datas needded to compute token.
   */
  protected function getNeededInfos($submission) {
    $secret_key = NULL;
    $identity_key = '';
    $validity_days = HmacUtils::DEFAULT_VALIDITY_DAYS;
    $elements = $submission->getWebform()->getElementsInitializedAndFlattened();

    foreach ($elements as $key => $element) {
      if (($element['#type'] ?? NULL) === 'identity_login_composite') {
        $secret_key = $element['#secret_key'] ?? NULL;
        $identity_key = $element['#webform_key'] ?? '';
        $validity_days = HmacUtils::tokenValidityDays($element);
        break;
      }
    }
    $values = $submission->getData();
    $cid = $values[$identity_key]['cid'] ?? '';
    // Sans cid ou sans secret, ne jamais minter un token : ce serait un
    // HMAC prévisible (clé vide) sur des données factices.
    $token = '';
    if (!empty($cid) && !empty($secret_key)) {
      $token = HmacUtils::mintToken((string) $cid,
        (string) ($values[$identity_key]['first_name'] ?? ''),
        (string) ($values[$identity_key]['last_name'] ?? ''),
        (string) ($values[$identity_key]['email'] ?? ''),
        (string) $secret_key,
        $validity_days);
    }
    return [
      'idtoken' => $token,
      'first_name' => $values[$identity_key]['first_name'] ?? '',
      'last_name' => $values[$identity_key]['last_name'] ?? '',
      'email' => $values[$identity_key]['email'] ?? '',
      'cid' => $cid,
    ];

  }

}
