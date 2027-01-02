<?php

	require_once("../../../_source/env.inc");
	require_once(GetSourceDir()."webservices_directory.inc");

	$strServiceSourceDir = GetWDKDir()."webservices/system/oauth2/";
	require_once($strServiceSourceDir."webservice_oauth2.inc");

	$arrayConfig = array();
	$arrayConfig["admin_email"] = GetAdminEmail();
	$arrayConfig["webservices"] = GetWebservicesDirectory();

	$webservice = new COAuth2WebService
	(
		$strServiceSourceDir,
		GetWebservicesDir()."/system/oauth2/",
		$arrayConfig,
		array()
	);
