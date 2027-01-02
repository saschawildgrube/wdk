<?php
	
	require_once(GetWDKDir()."wdk_unittest_recursivefilecheck.inc");
	
	class CTest extends CUnitTestRecursiveFileCheck
	{
		private $m_aConflictPatterns = array(
			"conflicted copy", // Dropbox
			"[Conflict]",      // Google Drive
			"[conflicted",     // pCloud
			"(conflicted");    // pCloud

		private $m_aGitPatterns = array(
			"config",
			"master",
			"HEAD");


		function __construct()
		{
			parent::__construct("Check for unintended files");
		}
		
		function OnTestCaseCheckFile($strFilePath)
		{
			$bUnintendedFile = false;
			$strExtention = GetExtentionFromPath($strFilePath);
			$strFileName = GetFileNameFromPath($strFilePath);
			
			// No temp files wanted
			if (	$strExtention == "tmp"
				||  $strExtention == "db")
			{
				$this->Trace("tmp file");
				$bUnintendedFile = true;
			}
			
			// No files allowed that do not match the general file name conventions
			if (StringCheckCharSet($strFilePath,CHARSET_FILEPATH) == false)
			{
				$this->Trace("charset");
				$bUnintendedFile = true;
			}
			
			// Sync tools sometimes leave conflicted copies.
			foreach ($this->m_aConflictPatterns as $strPattern)
			{
				if (FindString($strFileName,$strPattern) != -1)
				{
					$this->Trace("conflicted copy");
					$bUnintendedFile = true;
					break;
				}
			}

			// .git
			foreach ($this->m_aGitPatterns as $strPattern)
			{
				if ($strFileName == $strPattern)
				{
					$this->Trace("git");
					$bUnintendedFile = true;
					break;
				}
			}

			/*
			// PHP files other than index.php which are not part of a vendor library
			if (	$strExtention == "php"
				&&  $strFileName != "index.php")
			{
				if (	FindString($strFileName,'test_') == -1
					&&	FindString($strFilePath,'/quality/tests/') == -1)
				{
					if (FindString($strFilePath,'/vendor/') == -1)
					{
						$this->Trace("unexpected php file");
						$bUnintendedFile = true;
					}
				}	
			}
			*/


			if ($bUnintendedFile == true)
			{
				$this->Trace($strFilePath);
				$this->SetResult(false);				
			}
		}

		function OnTest()
		{
			parent::OnTest();
			$this->SetResult(true);
			$this->CheckDocumentRootDirectory();  
		}
	}
	
	

		
