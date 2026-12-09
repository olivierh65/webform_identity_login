<?php

namespace Drupal\webform_identity_login\CiviCRM;

use Civi\Api4\Contact;
use Civi\Token\Event\TokenRegisterEvent;
use Civi\Token\Event\TokenValueEvent;
use Civi\Token\AbstractTokenSubscriber;
use Civi\Token\TokenRow;
use Drupal\webform_identity_login\Utils\HmacUtils;
use Drupal\webform_identity_login\Utils\LoginUrlBuilder;

/**
 * Fournit le token {identity_login.url} pour les mailings CiviCRM.
 *
 * Usage dans un mailing CiviCRM :
 *   {identity_login.url_MON_WEBFORM_ID}
 *
 * Le secret_key est configuré dans chaque webform element "identity_login_composite".
 */
class IdentityLoginTokens extends AbstractTokenSubscriber {

  /**
   * {@inheritdoc}
   */
  public function __construct() {
    parent::__construct('identity_login', []);
  }

  /**
   * {@inheritdoc}
   *
   * Déclare dynamiquement un token par webform contenant un élément
   * identity_login_composite avec une secret_key configurée.
   */
  public function getActiveTokens(TokenValueEvent $e): array {
    $messageTokens = $e->getTokenProcessor()->getMessageTokens()[$this->entity] ?? [];

    $available = [];
    foreach ($this->getWebformConfigs() as $webform_id => $config) {
      $available[] = 'url_' . $webform_id;
    }

    return array_intersect($available, $messageTokens);
  }

  /**
   * {@inheritdoc}
   */
  public function prefetch(TokenValueEvent $e): void {
    // Pas de prefetch nécessaire, les données viennent du contexte du contact.
  }

  /**
   *
   */
  public function registerTokens(TokenRegisterEvent $e): void {
    /*  if ($e->getEntity() !== $this->entity) {
    return;
    } */

    foreach ($this->getWebformConfigs() as $webform_id => $config) {
      $e->register([
        'entity' => $this->entity,
        'field' => 'url_' . $webform_id,
        'label' => ts('Identity Login URL - %1', [1 => $webform_id]),
      ]);
    }
  }

  /**
   * {@inheritdoc}
   */
  public function evaluateToken(TokenRow $row, $entity, $field, $prefetch = NULL): void {
    // $field = 'url_MON_WEBFORM_ID'
    if (!str_starts_with($field, 'url_')) {
      return;
    }

    $webform_id = substr($field, 4);
    $configs = $this->getWebformConfigs();

    if (!isset($configs[$webform_id])) {
      $row->format('text/plain')->tokens('identity_login', $field, '');
      return;
    }

    $config = $configs[$webform_id];
    $secret_key = $config['secret_key'];
    $validity_days = $config['validity_days'] ?? HmacUtils::DEFAULT_VALIDITY_DAYS;

    // Récupérer le contact_id depuis le contexte du token.
    $contact_id = $row->context['contactId'] ?? NULL;

    if (!$contact_id || !$secret_key) {
      $row->format('text/plain')->tokens('identity_login', $field, '');
      return;
    }

    // Récupérer les données du contact via l'API CiviCRM.
    // Contact::get(FALSE) : ce subscriber s'exécute dans le contexte
    // système du mailing (cron), sans utilisateur CiviCRM connecté
    // susceptible de passer un contrôle d'ACL par contact.
    // Le destinataire est imposé par le contexte du token CiviCRM
    // (contactId du mailing) ; activer le contrôle d'ACL ici viderait
    // les tokens en cron. Ne pas « corriger » en Contact::get(TRUE)
    // sans adapter le contexte d'exécution du mailing.
    try {
      if ($contact_id == 1) {
        // Cas d'un en envoi de test a une adresse (pas une liste)
        // visiblement le contact_id est celui de l'utilisateur admin (1) au lieu de celui du contact de test, ce qui génère une erreur car il n'existe pas de UFMatch pour ce contact.
        // recherche le contact_id a partir de l'adresse mail.
        $matches = Contact::get(FALSE)
          ->addSelect('id', 'first_name', 'last_name', 'email_primary.email', 'phone_primary.phone')
          ->addWhere('email_primary.email', '=', $row->context['mailingActionTarget']['email'] ?? '')
          ->addWhere('id', '!=', 1)
          ->execute();
        if ($matches->count() !== 1) {
          // Email absent ou partagé entre plusieurs contacts : on ne
          // devine pas le destinataire (token pour le mauvais contact).
          \Civi::log()->warning('IdentityLoginTokens: envoi de test, @count contacts pour l\'email cible, token vide', [
            '@count' => $matches->count(),
          ]);
          $row->format('text/plain')->tokens('identity_login', $field, '');
          return;
        }
        $contact = $matches->first();
      }
      else {

        $contact = Contact::get(FALSE)
          ->addSelect('first_name', 'last_name', 'email_primary.email', 'phone_primary.phone')
          ->addWhere('id', '=', $contact_id)
          ->execute()
          ->first();
      }
    }
    catch (\Exception $e) {
      \Civi::log()->error('IdentityLoginTokens: erreur récupération contact @cid : @msg', [
        '@cid' => $contact_id,
        '@msg' => $e->getMessage(),
      ]);
      $row->format('text/plain')->tokens('identity_login', $field, '');
      return;
    }

    if (empty($contact['id'])) {
      $row->format('text/plain')->tokens('identity_login', $field, '');
      return;
    }

    // Construire l'URL via le builder partagé : URL absolue complète
    // (avec scheme, valide en href dans les clients mail) et sans le
    // numéro de téléphone, qui n'est pas nécessaire au login.
    $url = LoginUrlBuilder::buildUrl(
      $webform_id,
      (string) $contact['id'],
      (string) ($contact['first_name'] ?? ''),
      (string) ($contact['last_name'] ?? ''),
      (string) ($contact['email_primary.email'] ?? ''),
      (string) $secret_key,
      $validity_days
    );

    // Fournir le token dans les deux formats : les mailings text-only
    // ne doivent pas rendre une valeur vide.
    $row->format('text/html')->tokens('identity_login', $field, $url);
    $row->format('text/plain')->tokens('identity_login', $field, $url);
  }

  /**
   * Retourne la liste des webforms avec un élément identity_login_composite
   * configuré avec une secret_key.
   *
   * @return array
   *   Tableau indexé par webform_id :
   *   [
   *     'my_webform' => [
   *       'secret_key' => 'xxx',
   *       'validity_days' => 30,
   *     ],
   *   ]
   *   L'URL est construite à la demande par LoginUrlBuilder (absolue,
   *   avec scheme) : elle n'est plus stockée dans cette configuration.
   */
  protected function getWebformConfigs(): array {
    $configs = [];

    try {
      $webform_storage = \Drupal::entityTypeManager()->getStorage('webform');
      $webforms = $webform_storage->loadMultiple();

      foreach ($webforms as $webform) {
        $elements = $webform->getElementsDecodedAndFlattened();
        foreach ($elements as $element) {
          if (($element['#type'] ?? NULL) !== 'identity_login_composite') {
            continue;
          }

          $secret_key = $element['#secret_key'] ?? '';
          if (empty($secret_key)) {
            continue;
          }

          $configs[$webform->id()] = [
            'secret_key' => $secret_key,
            'validity_days' => HmacUtils::tokenValidityDays($element),
          ];

          // Un seul élément composite par webform.
          break;
        }
      }
    }
    catch (\Exception $e) {
      \Drupal::logger('webform_identity_login')->error(
        'Erreur lors de la récupération des configs webform : @msg',
        ['@msg' => $e->getMessage()]
      );
    }

    return $configs;
  }

}
