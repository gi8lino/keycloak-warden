package server_test

import "github.com/gi8lino/keycloak-warden/pkg/model"

// testManualCatalog constructs the safe catalog for default-target fixtures.
func testManualCatalog(names []string) model.DestinationCatalog {
	catalog := model.DestinationCatalog{Defaults: model.ManualRouting{Destinations: names}}
	for _, name := range names {
		catalog.Items = append(catalog.Items, model.Destination{
			Name: name,
			Role: "enforcement",
		})
	}
	return catalog
}
