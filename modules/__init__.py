# -*- coding: utf-8 -*-
"""采集模块目录。

启动脚本会按文件名顺序运行本目录下形如 mNNN_name.py 的模块；以下划线开头的文件
（如 _lib.py）是公共代码，不会被当成模块运行。每个模块提供：

    TITLE = "模块标题"
    def collect(ctx):
        ...
        return text, files   # text: str；files: [(相对文件名, bytes)]
"""
