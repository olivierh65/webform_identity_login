<?php

/**
 * @file
 */

use Drupal\webform_identity_login\CiviCRM\IdentityLoginTokens;
use Symfony\Component\DependencyInjection\Definition;

/**
 * Implémentation de hook_civicrm_container().
 *
 * La copie canonique de ce hook vit dans webform_identity_login.module
 * (avec les tags kernel.event_subscriber + civi.token_subscriber). La
 * présente copie existe pour le chargement par CiviCRM hors Drupal
 * (chargé via <file> du .info.xml). Le garde fonction_exists évite un
 * fatal « Cannot redeclare function » si les deux fichiers sont chargés
 * dans le même process (cas Drupal + CiviCRM).
 */
if (!function_exists('webform_identity_login_civicrm_container')) {
  function webform_identity_login_civicrm_container($container) {
    $definition = new Definition(
      IdentityLoginTokens::class
    );

    $definition->addTag('civi.token_subscriber');

    $container->setDefinition(
      'webform_identity_login.identity_login_tokens',
      $definition
    );
  }
}
