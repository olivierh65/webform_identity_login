<?php

namespace Drupal\webform_identity_login\Plugin\views\field;

use Drupal\views\ResultRow;
use Drupal\webform_identity_login\Utils\LoginUrlBuilder;

/**
 * Provides the identity login URL with token.
 *
 * @ViewsField("webform_identity_login_url")
 */
class WebformIdentityLoginUrl extends WebformIdentityToken {

  /**
   * {@inheritdoc}
   */
  public function render(ResultRow $values) {
    $submission = $this->getEntity($values);

    // L'URL contient un credential de connexion : même garde que le
    // champ token brut (accès view sur la soumission).
    if (!$submission || !$submission->access('view')) {
      return '';
    }

    $infos = $this->getNeededInfos($submission);

    if (!$infos['idtoken']) {
      return '';
    }

    $webform_id = $submission->getWebform()->id();

    return LoginUrlBuilder::buildUrlFromToken(
      $webform_id,
      (string) $infos['idtoken'],
      (string) $infos['cid'],
      (string) $infos['first_name'],
      (string) $infos['last_name'],
      (string) $infos['email']
    );
  }

}
