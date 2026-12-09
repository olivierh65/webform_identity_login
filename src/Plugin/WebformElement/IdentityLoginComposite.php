<?php

namespace Drupal\webform_identity_login\Plugin\WebformElement;

use Drupal\webform\Plugin\WebformElement\WebformCompositeBase;
use Drupal\Core\Form\FormStateInterface;
use Drupal\webform\WebformSubmissionInterface;

use Drupal\webform_identity_login\Utils\HmacUtils;

/**
 * @WebformElement(
 *   id = "identity_login_composite",
 *   label = @Translation("Identity login composite"),
 *   description = @Translation("Verifies identity and logs in user at step change."),
 *   category = @Translation("Custom"),
 *   multiline = FALSE,
 *   composite = TRUE,
 *   states_wrapper = TRUE,
 * )
 */
class IdentityLoginComposite extends WebformCompositeBase {

  /**
   * {@inheritdoc}
   */
  protected function defineDefaultProperties() {
    return [
      'secret_key' => '',
      'token_validity_days' => HmacUtils::DEFAULT_VALIDITY_DAYS,
    ] + parent::defineDefaultProperties();
  }

  /**
   * {@inheritdoc}
   */
  public function form(array $form, FormStateInterface $form_state) {
    $form = parent::form($form, $form_state);

    $form['secret_key'] = [
      '#type' => 'textfield',
      '#title' => $this->t('Secret key'),
      '#description' => $this->t('Clé secrète partagée avec CiviCRM pour signer le token.'),
      '#default_value' => $this->getElementProperty($form_state->getFormObject()->getElement(), 'secret_key'),
      '#required' => TRUE,
    ];

    $token_validity_days = $this->getElementProperty($form_state->getFormObject()->getElement(), 'token_validity_days');
    $form['token_validity_days'] = [
      '#type' => 'number',
      '#title' => $this->t('Token validity (days)'),
      '#description' => $this->t('Durée pendant laquelle un lien de connexion généré pour ce webform reste utilisable — réutilisable autant de fois que nécessaire jusqu\'à expiration. 0 = les tokens n\'expirent jamais. Activer une durée invalide immédiatement les anciens liens permanents de ce webform.'),
      '#default_value' => ($token_validity_days === NULL || $token_validity_days === '') ? HmacUtils::DEFAULT_VALIDITY_DAYS : $token_validity_days,
      '#min' => 0,
      '#required' => FALSE,
    ];

    return $form;
  }

  /**
   *
   */
  public function prepare(array &$element, ?WebformSubmissionInterface $webform_submission = NULL) {
    parent::prepare($element, $webform_submission);
  }

  /**
   * {@inheritdoc}
   */
  public function setDefaultValue(array &$element) {
    parent::setDefaultValue($element);

    $request = \Drupal::request();

    $cid        = $request->query->get('cid');
    $token      = $request->query->get('idtoken');
    $first_name = $request->query->get('first_name');
    $last_name  = $request->query->get('last_name');
    $email      = $request->query->get('email');

    // Sans paramètres d'identité dans l'URL, conserver les valeurs existantes.
    if (empty($cid) && empty($token) && empty($first_name)
      && empty($last_name) && empty($email)) {
      return;
    }

    if ((isset($element['#default_value']['cid'])) && (isset($element['#default_value']['idtoken']))) {
      // Le cid est déjà pré-rempli, on skip pour ne pas écraser une valeur valide.
      return;
    }

    $secret_key = $element['#secret_key'] ?? '';
    if (empty($secret_key)) {
      \Drupal::logger('webform_identity_login')->warning(
        'Secret key is not configured for cid @cid, element @key', ['@cid' => $cid, '@key' => $element['#webform_key']]
      );
      // Sans secret, aucune vérification n'est possible : ne rien
      // pré-remplir à partir des paramètres d'URL (fail-closed).
      return;
    }

    $verified = FALSE;
    if (!empty($cid) && !empty($token) && is_scalar($cid) && is_scalar($token)) {
      // Vérifier le HMAC et l'expiration avant de pré-remplir.
      $validity_days = HmacUtils::tokenValidityDays($element);
      $verified = HmacUtils::verifyToken((string) $token, (string) $cid, is_scalar($first_name) ? (string) $first_name : '', is_scalar($last_name) ? (string) $last_name : '', is_scalar($email) ? (string) $email : '', (string) $secret_key, $validity_days);
      if (!$verified) {
        \Drupal::logger('webform_identity_login')->warning(
          'Invalid HMAC token for cid @cid', ['@cid' => $cid]
        );
        // Token invalide, ne pas pré-remplir et ne pas log les autres paramètres pour éviter de divulguer des informations.
        \Drupal::messenger()->addWarning(t('Invalid token. Please contact the site administrator if you believe this is an error.'));
        return;
      }
      $verified = TRUE;
    }

    if (!$verified) {
      // Paramètres d'identité incomplets (cid/token manquants) : ne
      // jamais copier les query params dans #default_value sans
      // vérification HMAC réussie (fail-closed).
      return;
    }

    // Récupérer les sous-champs définis dans le composite.
    $composite_elements = $this->getCompositeElements($element);

    // Mapper tous les paramètres GET qui correspondent à un sous-champ.
    foreach ($request->query->all() as $param => $value) {
      if (isset($composite_elements[$param])) {
        $element['#default_value'][$param] = $value;
      }
    }
  }

}
