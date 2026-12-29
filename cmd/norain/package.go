package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

const packageLimit = 512 << 20

func packageCommand(args []string, out io.Writer) error {
	f := flag.NewFlagSet("upgrade "+args[0], flag.ContinueOnError)
	digest := f.String("sha256", "", "从可信来源获得的 SHA-256")
	var file, link string
	if args[0] == "verify" {
		f.StringVar(&file, "package", "", "本地安装包")
	} else {
		f.StringVar(&file, "out", "", "新安装包路径")
		f.StringVar(&link, "url", "", "HTTPS 安装包地址")
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	expected, err := hex.DecodeString(*digest)
	if err != nil || len(expected) != sha256.Size || f.NArg() != 0 || file == "" {
		return errors.New(upgradeHelp)
	}
	if args[0] == "verify" {
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("请选择本地安装包文件")
		}
		src, err := os.Open(file)
		if err != nil {
			return err
		}
		defer src.Close()
		err = checkPackage(src, io.Discard, expected)
		if err != nil {
			return err
		}
	} else {
		u, err := url.Parse(link)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return errors.New("请输入不含凭据的 HTTPS 地址")
		}
		if _, err := os.Lstat(file); !os.IsNotExist(err) {
			return errors.New("输出文件已存在或不可访问")
		}
		client := http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > 5 || r.URL.Scheme != "https" || r.URL.User != nil {
				return errors.New("拒绝不安全的重定向")
			}
			return nil
		}}
		res, err := client.Get(u.String())
		if err != nil {
			return errors.New("无法从 HTTPS 来源获取更新")
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK || res.ContentLength > packageLimit {
			return errors.New("更新响应无效或超过 512 MiB")
		}
		if err = publishPackage(res.Body, file, expected); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(out, "安装包 SHA-256 已核对 %x，尚未运行安装器。\n", expected)
	return err
}

func checkPackage(src io.Reader, dest io.Writer, expected []byte) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(h, dest), io.LimitReader(src, packageLimit+1))
	if err != nil || n == 0 || n > packageLimit {
		return errors.New("安装包为空、超过 512 MiB 或读写失败")
	}
	if [sha256.Size]byte(h.Sum(nil)) != [sha256.Size]byte(expected) {
		return errors.New("安装包 SHA-256 不匹配，已取消")
	}
	return nil
}

func publishPackage(src io.Reader, file string, expected []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(file), ".norain-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = checkPackage(src, tmp, expected)
	err = errors.Join(err, tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	return os.Link(tmp.Name(), file)
}
