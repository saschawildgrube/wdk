<?php

	require_once(GetWDKDir()."wdk_oauth2.inc");

	// CConfig lowercases keys; also accept arrays with the original .cfg spelling.
	function OAuth2NamedConfig($arrayConfig,$strPrefix)
	{
		$arrayResult = array();
		$strPrefix = strtolower($strPrefix);
		foreach ($arrayConfig as $strKey => $value)
		{
			$strKey = strtolower($strKey);
			if (strpos($strKey,$strPrefix) === 0)
			{
				$arrayResult[substr($strKey,strlen($strPrefix))] = $value;
			}
		}
		return $arrayResult;
	}

	function OAuth2ClientConfig($arrayConfig,$strClient)
	{
		return OAuth2NamedConfig($arrayConfig,$strClient."_OAUTH2_");
	}

	function OAuth2PrincipalConfig($arrayConfig,$strPrincipal)
	{
		return OAuth2NamedConfig($arrayConfig,$strPrincipal."_OAUTH2_PRINCIPAL_");
	}

	function OAuth2ConfigList($vValue)
	{
		if (is_array($vValue))
		{
			return $vValue;
		}
		if (!is_string($vValue))
		{
			return array();
		}
		return array_values(array_filter(array_map("trim",explode(",",$vValue)),"strlen"));
	}

	function OAuth2ConfigNumber($arrayConfig,$strName,$nDefault,$nMin,$nMax)
	{
		$vValue = ArrayGetValue($arrayConfig,$strName);
		if ($vValue === "")
		{
			return $nDefault;
		}
		if (!RegExpMatch((string)$vValue,'/^[0-9]+$/D'))
		{
			return false;
		}
		$nValue = (int)$vValue;
		if ($nValue < $nMin)
		{
			return false;
		}
		if ($nValue > $nMax)
		{
			return false;
		}
		return $nValue;
	}

	function OAuth2PrepareClientConfig($arrayConfig,$strClient)
	{
		if (!in_array($strClient,OAuth2ConfigList(ArrayGetValue($arrayConfig,"oauth2_clients")),true))
		{
			return false;
		}
		$arrayClient = array();
		$arrayConfig = OAuth2ClientConfig($arrayConfig,$strClient);
		$arrayFields = array
		(
			"provider","client_id","client_secret","authorization_url","token_url",
			"revocation_url","grant_type","scopes","auth_method"
		);
		foreach ($arrayFields as $strField)
		{
			$arrayClient[$strField] = ArrayGetValue($arrayConfig,$strField);
			if (!is_string($arrayClient[$strField]))
			{
				return false;
			}
		}
		$arrayClient["name"] = $strClient;
		$arrayClient["redirect_urls"] = OAuth2ConfigList(ArrayGetValue($arrayConfig,"redirect_urls"));
		$arrayClient["automatic_refresh"] = true;
		$strAutomatic = ArrayGetValue($arrayConfig,"automatic_refresh");
		if ($strAutomatic !== "")
		{
			if (!in_array((string)$strAutomatic,array("0","1"),true))
			{
				return false;
			}
			$arrayClient["automatic_refresh"] = ($strAutomatic == "1");
		}
		$arrayNumbers = array
		(
			"refresh_advance" => array(300,0,86400),
			"timeout" => array(15,1,30),
			"default_expires_in" => array(0,0,31536000),
			"max_attempts" => array(8,1,100),
			"retry_base" => array(30,1,3600),
			"retry_max" => array(3600,1,86400)
		);
		foreach ($arrayNumbers as $strField => $arrayLimits)
		{
			$arrayClient[$strField] = OAuth2ConfigNumber($arrayConfig,$strField,$arrayLimits[0],$arrayLimits[1],$arrayLimits[2]);
			if ($arrayClient[$strField] === false)
			{
				return false;
			}
		}
		$arrayParameterFields = array("authorization_parameters","token_parameters","refresh_parameters","revocation_parameters");
		foreach ($arrayParameterFields as $strField)
		{
			$vValue = ArrayGetValue($arrayConfig,$strField);
			$arrayClient[$strField] = array();
			if ($vValue !== "")
			{
				if (is_string($vValue))
				{
					$vValue = JsonDecode($vValue);
				}
				if (OAuth2MergeParameters(array(),$vValue) === false)
				{
					return false;
				}
				$arrayClient[$strField] = $vValue;
			}
		}
		if ($arrayClient["provider"] === "")
		{
			return false;
		}
		if ($arrayClient["client_id"] === "")
		{
			return false;
		}
		if (!in_array($arrayClient["grant_type"],array("authorization_code","client_credentials"),true))
		{
			return false;
		}
		if (!in_array($arrayClient["auth_method"],array("none","client_secret_basic","client_secret_post"),true))
		{
			return false;
		}
		if ($arrayClient["auth_method"] !== "none")
		{
			if ($arrayClient["client_secret"] === "")
			{
				return false;
			}
		}
		else
		{
			if ($arrayClient["grant_type"] === "client_credentials")
			{
				return false;
			}
		}
		if (!OAuth2CheckEndpoint($arrayClient["token_url"],$arrayClient["token_parameters"]))
		{
			return false;
		}
		if (!OAuth2CheckEndpoint($arrayClient["token_url"],$arrayClient["refresh_parameters"]))
		{
			return false;
		}
		if ($arrayClient["revocation_url"] !== "")
		{
			if (!OAuth2CheckEndpoint($arrayClient["revocation_url"],$arrayClient["revocation_parameters"]))
			{
				return false;
			}
		}
		if ($arrayClient["grant_type"] === "authorization_code")
		{
			if (!OAuth2CheckEndpoint($arrayClient["authorization_url"],$arrayClient["authorization_parameters"]))
			{
				return false;
			}
			if (count($arrayClient["redirect_urls"]) === 0)
			{
				return false;
			}
			foreach ($arrayClient["redirect_urls"] as $strURL)
			{
				if (!OAuth2CheckEndpoint($strURL,array()))
				{
					return false;
				}
			}
		}
		return $arrayClient;
	}

	function OAuth2PreparePrincipalConfig($arrayConfig,$strName)
	{
		$arrayPrincipal = OAuth2PrincipalConfig($arrayConfig,$strName);
		if (count($arrayPrincipal) === 0)
		{
			return false;
		}
		$arrayPrincipal["name"] = $strName;
		foreach (array("commands","clients","context_types","context_ids","connections") as $strField)
		{
			$arrayPrincipal[$strField] = OAuth2ConfigList(ArrayGetValue($arrayPrincipal,$strField));
		}
		$arrayPrincipal["admin"] = (ArrayGetValue($arrayPrincipal,"admin") == "1");
		$arrayPrincipal["scheduler"] = (ArrayGetValue($arrayPrincipal,"scheduler") == "1");
		return $arrayPrincipal;
	}
