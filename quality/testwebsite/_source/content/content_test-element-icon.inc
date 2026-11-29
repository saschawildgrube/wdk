<?php

	class CMyContent extends CContent
	{
		function OnRenderContent(&$arrayItems)
		{
			$icon = new CIconElement($this->GetWebsite(), 'default');
			$arrayItems['ELEMENT_ICON'] = $icon->RenderIcon('link');
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="discord-brands">'.$icon->RenderIcon('discord', 'brands').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="remove-">'.$icon->RenderIcon('remove', '').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="delete-">'.$icon->RenderIcon('delete', '').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="picture-o-">'.$icon->RenderIcon('picture-o', '').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="image-solid">'.$icon->RenderIcon('image', 'solid').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="star-regular">'.$icon->RenderIcon('star', 'regular').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="github-">'.$icon->RenderIcon('github', '').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="tripadvisor-">'.$icon->RenderIcon('tripadvisor', '').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="arrows-">'.$icon->RenderIcon('arrows', '').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="arrows-alt-">'.$icon->RenderIcon('arrows-alt', '').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="arrows-alt-fas">'.$icon->RenderIcon('arrows-alt', 'fas').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="facebook-">'.$icon->RenderIcon('facebook', '').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="facebook-brands">'.$icon->RenderIcon('facebook', 'brands').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="calendar-o-">'.$icon->RenderIcon('calendar-o', '').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="calendar-far">'.$icon->RenderIcon('calendar', 'far').'</p>';
			$arrayItems['ELEMENT_ICON'] .= '<p data-icon-case="file-pdf-o-">'.$icon->RenderIcon('file-pdf-o', '').'</p>';
		}
	}
	
