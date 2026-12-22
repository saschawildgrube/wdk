<?php


	function ShellEscapeArgumentString($strArgument)
	{
		$strResult = "'";
		
		if (!IsStringUTF8($strArgument))
		{
			$strArgument = StringEncodeUTF8($strArgument);
		}
		$nLength = mb_strlen($strArgument);	
		
		echo $nLength."\n";
		
		for ($nIndex = 0; $nIndex < $nLength; $nIndex++)
		{
			$nChar = mb_substr($strArgument,$nIndex,1); //$strArgument[$nIndex];
			if ($nChar == "'")
			{
				$strResult .= "'\\".$nChar."'";
			}
			else
			{
				$strResult .= $nChar;
			}
		}
		$strResult .= "'";
		return $strResult;
		
	}

	function ShellExecute(
		$strCommand,
		$arrayParams,
		$arrayEnv,
		$strStdin,
		&$arrayResult)
	{
		$arrayResult = array();
		$arrayResult['command'] = NULL;
		$arrayResult['stdout'] = NULL;
		$arrayResult['stderr'] = NULL;
	  $arrayResult['return'] = NULL;
	   
		if (!is_array($arrayParams))
		{
			return false;	
		}
		if (!is_string($strStdin))
		{
			$strStdin = '';
		}

		foreach ($arrayParams as $strParam)
		{
			$strCommand .= ' '.$strParam;	
		}
		
		if (!is_array($arrayEnv))
		{
			return false;	
		}

		$descriptorspec = array(
			0 => array('pipe', 'r'),  // stdin is a pipe that the child will read from
			1 => array('pipe', 'w'),  // stdout is a pipe that the child will write to
			2 => array('pipe', 'w')   // stderr is a pipe the the child will write to
		);
		$cwd = NULL;
		$pipes = array();
				
		$arrayResult['command'] = $strCommand;
		
		$ea = new CErrorAmnesty();
		
		$ea->Start();
		$process = proc_open(
			$strCommand,
			$descriptorspec,
			$pipes,
			$cwd,
			$arrayEnv);
		$ea->End();
			
		if (is_resource($process)) 
		{
			if ($strStdin != '')
			{
				fwrite($pipes[0],$strStdin);
				fflush($pipes[0]);	
			}
			$arrayResult['stdout'] = stream_get_contents($pipes[1]);
			$arrayResult['stderr'] = stream_get_contents($pipes[2]);
			fclose($pipes[0]); 
			fclose($pipes[1]);
			fclose($pipes[2]); 
			$nReturn = proc_close($process);	
			$arrayResult['return'] = $nReturn;
			return true;
		}
		return false;
	}

	function SudoShellExecute(
		$strCommand,
		$arrayParams,
		$arrayEnv,
		$strStdin,
		&$arrayResult)
	{
		if ($strCommand == '')
		{
			return false;	
		}
		if (!is_array($arrayParams))
		{
			return false;	
		}
		$arrayParams = ArrayAppend(
			array(
				'-n',
				$strCommand),
			$arrayParams);
		$strCommand = 'sudo';
		
		$bResult = ShellExecute(
			$strCommand,
			$arrayParams,
			$arrayEnv,
			$strStdin,
			$arrayResult);
			
		if ($bResult == true)
		{
			$nPosSudoErr = FindString(
				ArrayGetValue($arrayResult,'stderr'),
				'sudo: sorry, a password is required to run sudo');
			if ($nPosSudoErr != -1)	
			{
				return false;	
			}
		}
		return $bResult;
	}
	


	// Literal arguments, no shell. POSIX pipes are required for concurrent I/O.
	// Input data and arguments are deliberately omitted from result metadata.
	function ProcessExecute(
		$strExecutable,
		$arrayParams,
		$arrayEnv,
		$strStdin,
		&$arrayResult,
		$arrayExtraInput = array())
	{
		$arrayResult = array
		(
			'command' => NULL,
			'stdout' => '',
			'stderr' => '',
			'return' => NULL
		);
		if (PHP_VERSION_ID < 70400)
		{
			return false;
		}
		if (!function_exists('proc_open'))
		{
			return false;
		}
		if (DIRECTORY_SEPARATOR == '\\')
		{
			return false;
		}
		if (!is_string($strExecutable))
		{
			return false;
		}
		if ($strExecutable == '')
		{
			return false;
		}
		if (strpos($strExecutable, "\0") !== false)
		{
			return false;
		}
		if (!is_array($arrayParams))
		{
			return false;
		}
		if (!is_array($arrayEnv))
		{
			return false;
		}
		if (!is_array($arrayExtraInput))
		{
			return false;
		}
		$arrayCommand = array($strExecutable);
		foreach ($arrayParams as $strParam)
		{
			if (!is_string($strParam))
			{
				return false;
			}
			if (strpos($strParam, "\0") !== false)
			{
				return false;
			}
			$arrayCommand[] = $strParam;
		}
		foreach ($arrayEnv as $strName => $strValue)
		{
			if (!is_string($strName))
			{
				return false;
			}
			if ($strName == '')
			{
				return false;
			}
			if (strpbrk($strName, "=\0") !== false)
			{
				return false;
			}
			if (!is_string($strValue))
			{
				return false;
			}
			if (strpos($strValue, "\0") !== false)
			{
				return false;
			}
		}
		if (!is_string($strStdin))
		{
			$strStdin = '';
		}
		$arrayInput = array(0 => $strStdin);
		$arrayDescriptors = array
		(
			0 => array('pipe', 'r'),
			1 => array('pipe', 'w'),
			2 => array('pipe', 'w')
		);
		foreach ($arrayExtraInput as $nDescriptor => $strInput)
		{
			if (!is_int($nDescriptor))
			{
				return false;
			}
			if ($nDescriptor < 3)
			{
				return false;
			}
			if (!is_string($strInput))
			{
				return false;
			}
			$arrayDescriptors[$nDescriptor] = array('pipe', 'r');
			$arrayInput[$nDescriptor] = $strInput;
		}
		$pipes = array();
		$ea = new CErrorAmnesty();
		$ea->Start();
		$process = proc_open($arrayCommand, $arrayDescriptors, $pipes, NULL, $arrayEnv);
		$ea->End();
		if (!is_resource($process))
		{
			return false;
		}
		$bSuccess = true;
		$arrayOffsets = array();
		foreach ($pipes as $nDescriptor => $pipe)
		{
			if (!stream_set_blocking($pipe, false))
			{
				$bSuccess = false;
			}
			if (isset($arrayInput[$nDescriptor]))
			{
				$arrayOffsets[$nDescriptor] = 0;
			}
		}
		// Pump all descriptors together to avoid full-pipe deadlocks.
		while ($bSuccess)
		{
			$arrayRead = array();
			$arrayWrite = array();
			foreach ($pipes as $nDescriptor => $pipe)
			{
				if (isset($arrayInput[$nDescriptor]))
				{
					if ($arrayOffsets[$nDescriptor] == strlen($arrayInput[$nDescriptor]))
					{
						fclose($pipe);
						unset($pipes[$nDescriptor]);
					}
					else
					{
						$arrayWrite[$nDescriptor] = $pipe;
					}
				}
				else
				{
					if (feof($pipe))
					{
						fclose($pipe);
						unset($pipes[$nDescriptor]);
					}
					else
					{
						$arrayRead[$nDescriptor] = $pipe;
					}
				}
			}
			if (count($pipes) == 0)
			{
				break;
			}
			$arrayExcept = NULL;
			$ea->Start();
			$nReady = stream_select($arrayRead, $arrayWrite, $arrayExcept, NULL);
			$ea->End();
			if ($nReady === false)
			{
				$bSuccess = false;
				break;
			}
			foreach ($arrayWrite as $nDescriptor => $pipe)
			{
				$ea->Start();
				$nWritten = fwrite($pipe, substr($arrayInput[$nDescriptor], $arrayOffsets[$nDescriptor], 8192));
				$ea->End();
				if ($nWritten === false)
				{
					$bSuccess = false;
					break;
				}
				if ($nWritten === 0)
				{
					$bSuccess = false;
					break;
				}
				$arrayOffsets[$nDescriptor] += $nWritten;
			}
			foreach ($arrayRead as $nDescriptor => $pipe)
			{
				$strChunk = fread($pipe, 8192);
				if ($strChunk === false)
				{
					$bSuccess = false;
					break;
				}
				if ($nDescriptor == 1)
				{
					$arrayResult['stdout'] .= $strChunk;
				}
				else
				{
					$arrayResult['stderr'] .= $strChunk;
				}
			}
		}
		foreach ($pipes as $pipe)
		{
			fclose($pipe);
		}
		if (!$bSuccess)
		{
			proc_terminate($process);
		}
		$arrayResult['return'] = proc_close($process);
		if (!$bSuccess)
		{
			$arrayResult['stdout'] = '';
			$arrayResult['stderr'] = '';
			return false;
		}
		return true;
	}