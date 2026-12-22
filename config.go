package main

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/akerl/go-lambda/s3"
)

type configFile struct {
	Lifetime      int                 `json:"lifetime"`
	Domain        string              `json:"domain"`
	Base64SignKey string              `json:"signkey"`
	Base64EncKey  string              `json:"enckey"`
	SignKey       []byte              `json:"-"`
	EncKey        []byte              `json:"-"`
	ACLs          map[string][]string `json:"acls"`
	AuthURL       string              `json:"authurl"`
	RefreshRate   int64               `json:"refreshrate"`
}

var config *configFile

//revive:disable-next-line:cognitive-complexity
func loadConfig() (*configFile, error) {
	c := configFile{}
	cf, err := s3.GetConfigFromEnv(&c)
	if err != nil {
		return &c, err
	}
	cf.OnError = func(_ *s3.ConfigFile, err error) {
		fmt.Println(err)
	}
	//revive:disable-next-line:add-constant
	cf.Autoreload(60)

	if c.Lifetime == 0 {
		//revive:disable-next-line:add-constant
		c.Lifetime = 86400
	}

	if c.Base64SignKey == "" || c.Base64EncKey == "" {
		return &c, errors.New("signing and encryption keys not set")
	}

	c.SignKey, err = base64.URLEncoding.DecodeString(c.Base64SignKey)
	if err != nil {
		return &c, err
	}
	c.EncKey, err = base64.URLEncoding.DecodeString(c.Base64EncKey)
	if err != nil {
		return &c, err
	}

	if c.AuthURL == "" {
		return &c, errors.New("auth url not set")
	}

	if c.RefreshRate == 0 {
		//revive:disable-next-line:add-constant
		c.RefreshRate = 900
	}

	return &c, nil
}
