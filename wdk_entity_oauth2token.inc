<?php

	function GetEntityDefinitionOAuth2Token()
	{
		$arrayEntityDefinition = array(
			"dbtablename" => "System-OAuth2Tokens",
			"dbengine" => "InnoDB",
			"dbcharset" => "utf8mb4",
			"dbcollation" => "utf8mb4_bin",
			"indexattribute" => "connection_key",
			"userfriendlyattribute" => "connection_name",
			"noitemsfoundmessage" => "No OAuth2 connections found.",
			"webservice" => array(
				"name" => "system/oauth2",
				"itemtag" => "CONNECTION",
				"commands" => array()),
			"uniqueindices" => array(
				"connection_identity" => array("client","context_type","context_id","connection_name")),
			"indices" => array(
				"refresh_due" => array("status","next_refresh"),
				"provider_retry" => array("provider","retry_after")),
			"attributes" => array(
				"connection_key" => array(
					"type" => "string",
					"maxlen" => 64,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"client" => array(
					"type" => "string",
					"maxlen" => 64,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"provider" => array(
					"type" => "string",
					"maxlen" => 128,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"context_type" => array(
					"type" => "string",
					"maxlen" => 64,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"context_id" => array(
					"type" => "string",
					"maxlen" => 128,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"connection_name" => array(
					"type" => "string",
					"maxlen" => 128,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"payload" => array(
					"type" => "string",
					"maxlen" => 1048575,
					"readonly" => true,
					"webserviceparam" => false,
					"excludefromget" => true,
					"excludefromlist" => true,
					"hideinview" => true,
					"hideinlist" => true,
					"hideinexport" => true)
				,
				"status" => array(
					"type" => "string",
					"maxlen" => 32,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"failure_code" => array(
					"type" => "string",
					"maxlen" => 64,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"expires_at" => array(
					"type" => "integer",
					"min" => 0,
					"max" => PHP_INT_MAX,
					"default" => 0,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"next_refresh" => array(
					"type" => "integer",
					"min" => 0,
					"max" => PHP_INT_MAX,
					"default" => 0,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"last_refresh" => array(
					"type" => "integer",
					"min" => 0,
					"max" => PHP_INT_MAX,
					"default" => 0,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"last_attempt" => array(
					"type" => "integer",
					"min" => 0,
					"max" => PHP_INT_MAX,
					"default" => 0,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"retry_after" => array(
					"type" => "integer",
					"min" => 0,
					"max" => PHP_INT_MAX,
					"default" => 0,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"failure_count" => array(
					"type" => "integer",
					"min" => 0,
					"max" => PHP_INT_MAX,
					"default" => 0,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"http_status" => array(
					"type" => "integer",
					"min" => 0,
					"max" => PHP_INT_MAX,
					"default" => 0,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"created_at" => array(
					"type" => "integer",
					"min" => 0,
					"max" => PHP_INT_MAX,
					"default" => 0,
					"readonly" => true,
					"webserviceparam" => false)
				,
				"updated_at" => array(
					"type" => "integer",
					"min" => 0,
					"max" => PHP_INT_MAX,
					"default" => 0,
					"readonly" => true,
					"webserviceparam" => false)
			)
		);
		return $arrayEntityDefinition;
	}
