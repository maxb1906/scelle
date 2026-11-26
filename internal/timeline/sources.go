package timeline

// SourceNote explains what an artefact proves and does not prove.
type SourceNote struct {
	Label     string `json:"label"`
	Proves    string `json:"proves"`
	NotProves string `json:"notProves"`
}

// Sources is shown in the timeline legend ("ce que cet artefact prouve / ne prouve pas").
var Sources = map[string]SourceNote{
	"processus": {"Processus actifs",
		"Le processus tournait au moment de la collecte ; l'heure de création est fiable (horloge système).",
		"Ne dit pas comment le binaire est arrivé sur la machine ni qui l'a lancé à l'origine si le parent a disparu."},
	"reseau": {"Connexions réseau",
		"La connexion existait au moment de la collecte, rattachée au PID indiqué.",
		"Aucune date de début de connexion ; une connexion fermée juste avant la collecte n'apparaît pas."},
	"dns": {"Cache DNS",
		"Le nom a été résolu récemment par le client DNS de Windows.",
		"Pas d'horodatage ni de processus demandeur ; le cache est vidé au redémarrage et selon le TTL."},
	"prefetch": {"Prefetch",
		"Exécution du programme, avec jusqu'à 8 dernières dates et un compteur.",
		"Ne prouve ni la réussite de l'exécution, ni l'utilisateur ; désactivé sur certains serveurs et SSD."},
	"amcache": {"Amcache",
		"Présence ou installation du binaire, avec son SHA-1 et son chemin.",
		"N'est pas à lui seul une preuve d'exécution ; la date est celle de la dernière écriture de clé."},
	"shimcache": {"Shimcache (AppCompatCache)",
		"Le fichier a été vu par le système (présence sur le disque).",
		"Sur Windows 10/11, ce n'est PAS une preuve d'exécution ; la date est la modification du fichier listé."},
	"evenements": {"Journaux d'événements",
		"Événement enregistré par Windows à l'heure indiquée.",
		"L'absence d'événement ne prouve rien : audit désactivé (4688 souvent), journal tourné ou effacé (1102/104)."},
	"services": {"Services",
		"Configuration du service au moment de la collecte ; LastWrite = dernière modification de la clé.",
		"LastWrite n'est pas forcément la date d'installation (une mise à jour réécrit la clé)."},
	"taches": {"Tâches planifiées",
		"Tâche présente au moment de la collecte, avec son action.",
		"La date d'enregistrement est déclarative et falsifiable."},
	"registre": {"Clés de démarrage (Run, Winlogon, IFEO…)",
		"Entrée de persistance présente au moment de la collecte.",
		"La date est le LastWrite de la clé parente, partagée par toutes ses valeurs."},
	"demarrage": {"Dossiers Démarrage",
		"Fichier présent dans un dossier lancé à l'ouverture de session.",
		"Les dates de fichier sont modifiables (timestomping)."},
	"wmi": {"Abonnements WMI",
		"Abonnement d'événement permanent présent au moment de la collecte.",
		"Pas d'horodatage fiable."},
	"navigateur": {"Extensions de navigateur",
		"Extension installée dans le profil, avec ses permissions et sa source.",
		"La date d'installation est déclarée par le navigateur."},
	"systeme": {"Système",
		"Repères de la collecte (démarrage, heure système).",
		"L'horloge de la machine peut être fausse : comparer à l'heure de référence de l'opérateur."},
}
