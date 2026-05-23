'use client';

import {
  ResizableHandle,
  ResizablePanel,
  ResizablePanelGroup,
} from '@/components/ui/resizable';
import { SelectScrollable } from './Select';
import { Input } from '@/components/ui/input';
import { Button } from './ui/button';
import React, { useEffect, useRef, useState } from 'react';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Progress } from '@/components/ui/progress';
import { useToast } from '@/components/ui/use-toast';
import Image from 'next/image';
import { Tree } from './TreeNode';
import { ChevronDown } from 'lucide-react';


const buildTree = (filePaths) => {
  const root = [];
  filePaths.forEach((path) => {
    const parts = path.split('/');
    let currentLevel = root;
    parts.forEach((part, index) => {
      const existingNode = currentLevel.find((node) => node.label === part);
      if (existingNode) {
        currentLevel = existingNode.children;
      } else {
        const newNode = { key: `${currentLevel.length}`, label: part, children: [] };
        currentLevel.push(newNode);
        if (index === parts.length - 1) {
          delete newNode.children;
        } else {
          currentLevel = newNode.children;
        }
      }
    });
  });
  return root;
};

function isValidGitHubURL(url) {
  const githubRegex = /^(https?:\/\/)?(www\.)?github\.com\/\S*$/;
  return githubRegex.test(url);
}

const Resizable = () => {
  const { toast } = useToast();
  const [filename, setFilename] = useState('GitHub Repo');
  const [ws, setWs] = useState(null);
  const getInput = useRef();
  const vulnContainerRef = useRef();
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [progress, setProgress] = useState(0);
  const [loading, setLoading] = useState(false);
  const [disableBtn, setDisableBtn] = useState(false);
  const [fileStructure, setFileStructure] = useState({});

  // Refs so the onmessage closure always sees current values
  const fileLengthRef = useRef(0);   // total PHP files
  const fileDoneRef   = useRef(0);   // files fully AI-scanned so far

  useEffect(() => {
    const newWs = new WebSocket('ws://localhost:8765');

    newWs.onmessage = (event) => {
      let data;
      try {
        data = JSON.parse(event.data);
      } catch (err) {
        console.log('JSON parse error:', err);
        return;
      }

      console.log('Parsed data:', data);

      // ── Total file count — store in ref for progress math ─────────────────
      if (data.file_length !== undefined) {
        fileLengthRef.current = parseInt(data.file_length, 10);
        console.log('File length received:', fileLengthRef.current);

        // ── One file fully done → advance progress bar by 1 / total ──────────
      } else if (data.status === 'file_done') {
        fileDoneRef.current += 1;
        const pct = Math.round((fileDoneRef.current / fileLengthRef.current) * 100);
        setProgress(Math.min(pct, 100));   // clamp just in case
        console.log(`file_done ${fileDoneRef.current}/${fileLengthRef.current} → ${pct}%`);

        // ── Vulnerability card (regex OR ai) ──────────────────────────────────
      } else if (data.any_vulnerability_found === 'true') {
        setLoading(false);
        setVulnerabilities((prev) => [
          ...prev,
          {
            source: data.source,
            vulnerability_type: data.vulnerability_type,
            location: data.location,
            line_number: data.line_number ?? '',
            vulnerability_description: data.vulnerability_description,
            solution_description: data.solution_description,
          },
        ]);

        // ── All done ──────────────────────────────────────────────────────────
      } else if (data.status === 'completed') {
        setProgress(100);
        setDisableBtn(false);
        toast({ title: 'XENO AI', description: 'Analysis Completed Successfully' });

        // ── File tree ─────────────────────────────────────────────────────────
      } else if (data.file_structure) {
        setFileStructure(buildTree(data.file_structure));

        // ── Errors ────────────────────────────────────────────────────────────
      } else if (data.error) {
        setLoading(false);
        setDisableBtn(false);
        toast({
          variant: 'destructive',
          title: 'Uh oh! Something went wrong.',
          description: data.error,
        });
      }
    };

    setWs(newWs);
    return () => newWs.close();
  }, [toast]);


  const sendData = () => {
    setVulnerabilities([]);
    setLoading(true);
    setDisableBtn(true);
    setProgress(0);
    fileLengthRef.current = 0;
    fileDoneRef.current   = 0;

    if (ws && getInput.current) {
      const url = getInput.current.value;
      if (!isValidGitHubURL(url)) {
        setLoading(false);
        return;
      }
      const parts = url.split('/');
      const repoName = parts[parts.length - 1].replace('.git', '');
      setFilename(repoName);
      ws.send(JSON.stringify({ url }));
    }
  };


  return (
      <ResizablePanelGroup
          direction="horizontal"
          className="h-screen w-full rounded-lg border"
      >
        <ResizablePanel defaultSize={15}>
          <div className="flex h-full flex-col">
            <div className="border-b flex justify-center items-center w-full h-[60px] p-2">
              <SelectScrollable />
            </div>
            {!(Object.keys(fileStructure).length === 0) && (
                <div className="w-full gap-2 p-2 h-full flex flex-col overflow-auto">
              <span className="text-sm flex font-medium">
                <ChevronDown className="mr-2 w-[16px]" />
                {filename}
              </span>
                  <Tree treeData={fileStructure} className="ml-8" />
                </div>
            )}
          </div>
        </ResizablePanel>

        <ResizableHandle />

        <ResizablePanel defaultSize={45}>
          <div className="flex flex-col h-full">
            <div className="border-b flex justify-between items-center w-full h-[60px] p-6">
              <span className="text-lg font-medium tracking-wide">{filename}</span>
              {progress > 0 && (
                  <div className="flex flex-col text-xs gap-2">
                    <span>{progress}% Repo Analyzed</span>
                    <Progress className="w-[100%] rounded h-[5px]" value={progress} />
                  </div>
              )}
            </div>

            <div className="m-2 flex flex-row gap-2">
              <Input ref={getInput} type="text" placeholder="GitHub URL" />
              <Button onClick={sendData} disabled={disableBtn}>Submit</Button>
            </div>

            <div
                id="hub"
                ref={vulnContainerRef}
                className="flex flex-col h-full gap-2 w-full p-2 overflow-y-auto"
            >
              {loading && (
                  <div className="text-white flex justify-center h-full items-center">
                    <Image src="/logoWithWhite.png" className="mr-4 spin-infinite" alt="Logo" width={20} height={20} />
                    <span className="text-xs">Spinning Containers</span>
                  </div>
              )}

              {!loading && vulnerabilities.length === 0 && (
                  <div className="text-white flex justify-center h-full items-center">
                    <Image src="/logoWithWhite.png" className="mr-4" alt="Logo" width={20} height={20} />
                  </div>
              )}

              {vulnerabilities.map((vuln, index) => (
                  <Card key={index} className="cursor-pointer hover:bg-neutral-700">
                    <CardHeader>
                      <div className="flex items-center justify-between">
                        <CardTitle className="text-base">{vuln.vulnerability_type}</CardTitle>
                        <span
                            className={`text-[10px] font-semibold px-2 py-0.5 rounded-full ${
                                vuln.source === 'regex'
                                    ? 'bg-yellow-500/20 text-yellow-400'
                                    : 'bg-blue-500/20 text-blue-400'
                            }`}
                        >
                      {vuln.source === 'regex' ? '⚡ Instant' : '🤖 AI'}
                    </span>
                      </div>
                      <CardDescription className="text-xs">
                        File: {vuln.location}
                        {vuln.line_number && ` · Line ${vuln.line_number}`}
                      </CardDescription>
                    </CardHeader>
                    <CardContent>
                      <CardDescription className="text-white text-xs">
                        Vulnerability: {vuln.vulnerability_description}
                      </CardDescription>
                      <CardDescription className="text-white mt-2 text-xs">
                        Solution: {vuln.solution_description}
                      </CardDescription>
                    </CardContent>
                  </Card>
              ))}
            </div>
          </div>
        </ResizablePanel>

        <ResizableHandle />

        <ResizablePanel defaultSize={50}>
          <div className="flex h-full justify-center">
            <div className="border-b w-full h-[60px]"></div>
          </div>
        </ResizablePanel>
      </ResizablePanelGroup>
  );
};

export default Resizable;